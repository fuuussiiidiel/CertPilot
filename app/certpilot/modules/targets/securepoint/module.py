"""Zielmodul „Securepoint UTM“: Zertifikat per SSH auf die UTM importieren und Diensten zuweisen.

Ablauf einer Verteilung (deploy):
  1. Zertifikatsliste der UTM lesen („cert get“)
  2. fehlende Zwischenzertifikate einzeln importieren (die UTM übernimmt die
     Kette nicht zusammen mit dem Zertifikat)
  3. Zertifikat mit privatem Schlüssel importieren („cert import“ im
     JSON-Modus, Zertifikat und Schlüssel als ein PEM). Ist es schon da
     (gleicher Subject Key Identifier), wird das vorhandene benutzt.
  4. die gewählten Dienste umstellen: Jeder Dienst merkt sich sein Zertifikat
     in einer Variablen („extc value set …“). Die alten Werte kommen in die
     Sicherung für den Rücksprung.
  5. betroffene Dienste neu starten (Weboberfläche zuletzt), Konfiguration
     speichern
  6. alte, von CertPilot importierte Zertifikate löschen, die kein Dienst mehr
     nutzt (das direkt vorherige bleibt für den Rücksprung)
verify():   Variablen erneut lesen, optional per TLS den Fingerprint prüfen
rollback(): alte Werte zurückschreiben, Dienste neu starten, das neu
            importierte Zertifikat wieder löschen
cleanup():  beim Löschen einer Zuweisung ungenutzte CertPilot-Zertifikate
            entfernen

Getestet mit UTM-Firmware 14.2. Doku: docs/module/securepoint.md
"""

from dataclasses import dataclass
from datetime import datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import DeployResult, Result, TargetModule
from certpilot.modules.common.tls import PROTOCOL_CHOICES, PROTOCOL_HELP, Protocol, check_served_certificate
from certpilot.modules.fields import ModuleConfig, field
from certpilot.modules.targets.securepoint.utm import UtmCli, UtmConnection, UtmError

# Namen der Zertifikate, die CertPilot importiert, beginnen so. Nur solche löscht CertPilot wieder.
NAME_PREFIX = "CertPilot: "


@dataclass(frozen=True)
class Service:
    label: str
    app: str  # Anwendung auf der UTM (extc / appmgmt)
    variable: str
    by_name: bool = False  # True: Variable enthält den Namen des Zertifikats statt der ID


# Schlüssel = Feldname in der Zuweisung
SERVICES: dict[str, Service] = {
    "webui": Service("Weboberfläche (Admin- und User-Interface)", "webserver", "WEBUI_CERT_ID"),
    "mailrelay": Service("Mailrelay (TLS als Server)", "smtpd", "TLS_CERT_CN", by_name=True),
    "reverse_proxy": Service("Reverse-Proxy (globales Zertifikat)", "squid-reverse", "SSLPROXY_CERT_ID"),
    "cvpn": Service("Clientless VPN", "cvpn", "CVPN_CERT_ID"),
    "captive_portal": Service("Captive Portal", "http_proxy", "CAPTIVEPORTAL_CERT_ID"),
}


class Config(ModuleConfig):
    host: str = field("UTM", "DNS-Name oder IP-Adresse der UTM.", placeholder="utm.example.org", min_length=1)
    port: int = field("SSH-Port", default=22, ge=1, le=65535)
    username: str = field(
        "Benutzer", "Empfohlen: ein eigener Admin-Benutzer „certpilot“ in einer Gruppe mit der Berechtigung "
        "„Firewall Administrator“. „root“ meldet sich stattdessen mit dem SSH-Schlüssel von CertPilot an.",
        default="certpilot", min_length=1)
    password: str = field("Passwort", "Passwort des Benutzers. Bei root leer lassen.", default="", secret=True)


class Assignment(ModuleConfig):
    webui: bool = field(SERVICES["webui"].label, "Zertifikat für Admin-Oberfläche (Port 11115) und "
                        "User-Interface (Port 443).", default=True)
    mailrelay: bool = field(SERVICES["mailrelay"].label, "Anwendungen → Mailrelay → Relaying, TLS-Einstellungen.",
                            default=False)
    reverse_proxy: bool = field(SERVICES["reverse_proxy"].label, "Globales SSL-Zertifikat des Reverse-Proxys.",
                                default=False)
    cvpn: bool = field(SERVICES["cvpn"].label, default=False)
    captive_portal: bool = field(SERVICES["captive_portal"].label, default=False)
    verify_host: str = field(
        "Prüfen: Adresse", "Wo CertPilot nach dem Verteilen per TLS prüft, ob das neue Zertifikat ausgeliefert "
        "wird. Leer: die Adresse der UTM, aber nur, wenn die Weboberfläche gewählt ist.", default="")
    verify_port: int = field("Prüfen: Port", "443 = User-Interface, 11115 = Admin-Oberfläche, 25 = Mailrelay "
                             "(STARTTLS).", default=443, ge=1, le=65535)
    verify_protocol: Protocol = field("Prüfen: Protokoll", PROTOCOL_HELP, default="auto", choices=PROTOCOL_CHOICES)
    verify_servername: str = field("Prüfen: Servername (SNI)", "Nur nötig, wenn der Dienst mehrere Seiten "
                                   "ausliefert (z. B. beim Reverse-Proxy).", default="")


@dataclass
class UtmCert:
    id: int
    name: str
    flags: list[str]
    used_by: list[str]
    common_name: str
    valid_till: str
    ski: str


def subject_key_identifier(cert: x509.Certificate) -> str:
    """Subject Key Identifier so, wie die UTM ihn anzeigt (AB:CD:…)."""
    try:
        digest = cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest
    except x509.ExtensionNotFound:
        digest = x509.SubjectKeyIdentifier.from_public_key(cert.public_key()).digest
    return ":".join(f"{b:02X}" for b in digest)


def common_name(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(names[0].value) if names else "Zertifikat"


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _as_list(value) -> list[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [v.strip() for v in str(value or "").split(",") if v.strip()]


def parse_certs(content) -> list[UtmCert]:
    """Antwort von „cert get“ (JSON) in eine Liste."""
    certs = []
    for entry in content if isinstance(content, list) else []:
        if not isinstance(entry, dict) or "id" not in entry:
            continue
        ski = ""
        for ext in entry.get("content") or []:
            if isinstance(ext, dict) and ext.get("ext_name") == "X509v3 Subject Key Identifier":
                ski = str(ext.get("ext_value", "")).strip().upper()
        certs.append(UtmCert(
            id=int(entry["id"]), name=str(entry.get("name", "")), flags=_as_list(entry.get("flags")),
            used_by=_as_list(entry.get("used_by_app")), common_name=str(entry.get("common_name", "")),
            valid_till=str(entry.get("valid_till", "")), ski=ski))
    return certs


def parse_extc(output: str, variable: str) -> str | None:
    """Wert einer Variablen aus der Tabelle von „extc value get application …“ (None = gibt es nicht)."""
    for line in output.splitlines():
        parts = [p.strip() for p in line.split("|")]
        if len(parts) >= 3 and parts[1] == variable:
            return parts[2]
    return None


def _valid_till_date(value: str) -> datetime | None:
    try:
        return datetime.strptime(value[:10], "%Y-%m-%d")
    except ValueError:
        return None


def _quote(value: str) -> str:
    if '"' in value or "\n" in value:
        raise UtmError(f"Ungültiges Zeichen im Wert „{value}“.")
    return f'"{value}"'


class Module(TargetModule):
    name = "Securepoint UTM"
    description = ("Importiert das Zertifikat per SSH auf eine Securepoint UTM und weist es Diensten zu "
                   "(Weboberfläche, Mailrelay, Reverse-Proxy …). Prüft danach per TLS.")
    version = "1.0"
    docs = "module/securepoint.md"
    Config = Config
    Assignment = Assignment
    supports_dry_run = True
    supports_rollback = True
    supports_cleanup = True

    def validate_config(self) -> list[str]:
        if self.config.username != "root" and not self.config.password:
            return ["Passwort: Für einen Admin-Benutzer ist ein Passwort nötig (nur root meldet sich mit dem "
                    "SSH-Schlüssel an)."]
        return []

    def validate_assignment(self, assignment: Assignment) -> list[str]:
        if not self.services(assignment):
            return ["Mindestens einen Dienst auswählen, der das Zertifikat bekommen soll."]
        return []

    # --- Hilfen ---

    @staticmethod
    def services(assignment: Assignment) -> list[Service]:
        return [service for key, service in SERVICES.items() if getattr(assignment, key)]

    def connect(self, learn_host_key: bool = False) -> UtmConnection:
        key = ""
        if self.config.username == "root" and self.context.ssh_private_key is not None:
            key = self.context.ssh_private_key()
        return UtmCli(self.config.host, self.config.port, self.config.username, self.context.work_dir / "known_hosts",
                      password=self.config.password, private_key_pem=key, learn_host_key=learn_host_key)

    @staticmethod
    def list_certs(utm: UtmConnection) -> list[UtmCert]:
        return parse_certs(utm.json("cert", ["get"]))

    @staticmethod
    def read_value(utm: UtmConnection, service: Service) -> str:
        value = parse_extc(utm.text(f"extc value get application {_quote(service.app)}"), service.variable)
        if value is None:
            raise UtmError(f"Die UTM kennt die Variable {service.variable} der Anwendung {service.app} nicht. "
                           f"Ist der Dienst „{service.label}“ auf dieser Firmware vorhanden?")
        return value

    @staticmethod
    def write_value(utm: UtmConnection, service: Service, value: str) -> None:
        utm.text(f"extc value set application {_quote(service.app)} variable {_quote(service.variable)} "
                 f"value {_quote(value)}")

    @staticmethod
    def restart(utm: UtmConnection, apps: set[str], steps: list[str]) -> list[str]:
        """Startet die Dienste neu. Gibt die zurück, die sich nicht neu starten ließen.

        Ein Dienst, der auf der UTM nicht läuft (z. B. ein ungenutzter Reverse-Proxy), lässt sich
        nicht neu starten. Das ist kein Grund abzubrechen: Die Variable ist gesetzt und gilt, sobald
        der Dienst läuft. Ob ein laufender Dienst das Zertifikat ausliefert, zeigt die TLS-Prüfung.
        """
        failed = []
        # Die Weboberfläche zuletzt: Ihr Neustart unterbricht kurz die Verbindung zur Admin-Oberfläche.
        for app in sorted(apps, key=lambda a: (a == "webserver", a)):
            try:
                utm.text(f"appmgmt restart application {_quote(app)}")
                steps.append(f"Dienst {app} neu gestartet")
            except UtmError as exc:
                failed.append(app)
                steps.append(f"Dienst {app} läuft nicht und wurde nicht neu gestartet ({exc}). Das Zertifikat ist "
                             f"eingetragen und gilt, sobald der Dienst auf der UTM gestartet wird.")
        return failed

    @staticmethod
    def save_config(utm: UtmConnection, steps: list[str]) -> None:
        utm.text("system config save")
        steps.append("Konfiguration auf der UTM gespeichert")

    @staticmethod
    def describe(value: str, certs: list[UtmCert], by_name: bool) -> str:
        if not value or value == "0":
            return "(keins)"
        match = next((c for c in certs if (c.name == value if by_name else str(c.id) == value)), None)
        if match is None:
            return value
        return f"{match.name} (ID {match.id}, gültig bis {match.valid_till[:10] or '?'})"

    # --- Verbindungstest ---

    def test_connection(self) -> Result:
        try:
            with self.connect(learn_host_key=True) as utm:
                details = [f"Server-Schlüssel: {utm.host_key_fingerprint}"
                           + (" (neu gespeichert)" if utm.new_host_key else " (bekannt)"),
                           f"angemeldet als: {self.config.username}",
                           f"Firmware: {self.firmware(utm)}"]
                certs = self.list_certs(utm)
                details.append(f"{len(certs)} Zertifikat(e) auf der UTM")
                for service in SERVICES.values():
                    try:
                        value = self.read_value(utm, service)
                        details.append(f"{service.label}: {self.describe(value, certs, service.by_name)}")
                    except UtmError as exc:
                        details.append(f"{service.label}: nicht lesbar ({exc})")
        except UtmError as exc:
            return Result(False, str(exc))
        return Result(True, "Verbindung erfolgreich.", details)

    @staticmethod
    def firmware(utm: UtmConnection) -> str:
        try:
            content = utm.json("system", ["info"])
        except UtmError:
            return "unbekannt"
        for entry in content if isinstance(content, list) else []:
            if isinstance(entry, dict) and entry.get("attribute") == "version":
                return str(entry.get("value", "unbekannt"))
        return "unbekannt"

    # --- Verteilung ---

    def import_name(self, bundle: CertificateBundle) -> str:
        return f"{NAME_PREFIX}{common_name(bundle.certificate())} bis {bundle.not_after:%Y-%m-%d}"

    @staticmethod
    def find(certs: list[UtmCert], ski: str) -> UtmCert | None:
        return next((c for c in certs if c.ski and c.ski == ski), None)

    def existing_leaf(self, certs: list[UtmCert], bundle: CertificateBundle) -> UtmCert | None:
        """Das Zertifikat, falls es schon auf der UTM ist. Fehler, wenn nur der Schlüssel gleich ist."""
        match = self.find(certs, subject_key_identifier(bundle.certificate()))
        if match is None:
            return None
        till = _valid_till_date(match.valid_till)
        if till is not None and abs(till - bundle.not_after.replace(tzinfo=None)) > timedelta(days=1):
            raise UtmError(
                f"Auf der UTM gibt es schon ein Zertifikat mit demselben Schlüssel, aber anderer Laufzeit: "
                f"{match.name} (ID {match.id}, gültig bis {match.valid_till[:10]}). Die UTM erlaubt jeden Schlüssel "
                f"nur einmal. Das alte Zertifikat auf der UTM löschen oder ein Zertifikat mit neuem Schlüssel "
                f"ausstellen.")
        if "KEY" not in match.flags:
            raise UtmError(f"Das Zertifikat ist auf der UTM schon vorhanden ({match.name}, ID {match.id}), aber "
                           f"ohne privaten Schlüssel. Bitte dort löschen; CertPilot importiert es dann neu.")
        return match

    def deploy(self, bundle: CertificateBundle, assignment: Assignment, dry_run: bool = False) -> DeployResult:
        steps: list[str] = []
        backup: dict = {}
        services = self.services(assignment)
        try:
            with self.connect() as utm:
                certs = self.list_certs(utm)
                missing_chain = []
                for ca in bundle.chain():
                    found = self.find(certs, subject_key_identifier(ca))
                    if found:
                        steps.append(f"Zwischenzertifikat {common_name(ca)} ist vorhanden (ID {found.id})")
                    else:
                        missing_chain.append(ca)
                leaf = self.existing_leaf(certs, bundle)
                old = {service.variable: self.read_value(utm, service) for service in services}

                if dry_run:
                    for ca in missing_chain:
                        steps.append(f"würde Zwischenzertifikat {common_name(ca)} importieren")
                    steps.append(f"Zertifikat ist schon vorhanden: {leaf.name} (ID {leaf.id})" if leaf else
                                 f"würde Zertifikat als „{self.import_name(bundle)}“ importieren")
                    for service in services:
                        steps.append(f"{service.label}: bisher {self.describe(old[service.variable], certs, service.by_name)}"
                                     f" → würde umgestellt")
                    return DeployResult(True, "Trockenlauf erfolgreich: Verbindung und Zugriff auf die UTM "
                                        "funktionieren.", steps)

                for ca in missing_chain:
                    self._import(utm, {"name": common_name(ca), "certificate": _pem(ca)}, allow_duplicate=True)
                    steps.append(f"Zwischenzertifikat {common_name(ca)} importiert")
                if leaf is None:
                    new_id = self._import(utm, {"name": self.import_name(bundle),
                                                "certificate": bundle.cert_pem.rstrip("\n") + "\n" + bundle.key_pem})
                    certs = self.list_certs(utm)
                    leaf = next((c for c in certs if c.id == new_id), None)
                    if leaf is None:
                        raise UtmError(f"Zertifikat wurde importiert (ID {new_id}), ist aber nicht in der Liste.")
                    backup["imported"] = [leaf.id]
                    steps.append(f"Zertifikat als „{leaf.name}“ importiert (ID {leaf.id})")
                    if "KEY" not in leaf.flags:
                        raise UtmError("Die UTM hat den privaten Schlüssel nicht übernommen.")
                else:
                    steps.append(f"Zertifikat ist schon vorhanden: {leaf.name} (ID {leaf.id})")

                backup["values"] = old
                changed_apps: set[str] = set()
                for service in services:
                    value = leaf.name if service.by_name else str(leaf.id)
                    if old[service.variable] == value:
                        steps.append(f"{service.label}: nutzt das Zertifikat bereits")
                        continue
                    self.write_value(utm, service, value)
                    changed_apps.add(service.app)
                    steps.append(f"{service.label}: {self.describe(old[service.variable], certs, service.by_name)}"
                                 f" → {leaf.name}")
                not_restarted = self.restart(utm, changed_apps, steps)
                if changed_apps:
                    self.save_config(utm, steps)
                self._remove_unused(utm, {leaf.id} | self._ids_of(old, certs), steps)
        except UtmError as exc:
            return DeployResult(False, str(exc), steps, backup if backup.get("values") else {})
        message = f"Zertifikat auf der UTM {len(services)} Dienst(en) zugewiesen."
        if not_restarted:
            message += f" Nicht gestartet (Zertifikat ist eingetragen): {', '.join(not_restarted)}."
        return DeployResult(True, message, steps, backup)

    @staticmethod
    def _import(utm: UtmConnection, arguments: dict, allow_duplicate: bool = False) -> int:
        try:
            content = utm.json("cert", ["import"], arguments)
        except UtmError as exc:
            if allow_duplicate and "UNIQUE" in str(exc):
                return 0  # Zwischenzertifikat gibt es schon
            raise
        try:
            return int(content[0]["id"])
        except (IndexError, KeyError, TypeError, ValueError):
            raise UtmError(f"Unerwartete Antwort auf „cert import“: {content!r}"[:300]) from None

    @staticmethod
    def _ids_of(values: dict, certs: list[UtmCert]) -> set[int]:
        """IDs der Zertifikate, auf die die gesicherten Werte zeigen (ID oder Name)."""
        ids = set()
        for value in values.values():
            for cert in certs:
                if str(cert.id) == value or cert.name == value:
                    ids.add(cert.id)
        return ids

    def _remove_unused(self, utm: UtmConnection, keep: set[int], steps: list[str]) -> list[str]:
        """Löscht von CertPilot importierte Zertifikate, die kein Dienst nutzt. Gibt die Namen zurück."""
        removed = []
        for cert in self.list_certs(utm):
            if cert.name.startswith(NAME_PREFIX) and not cert.used_by and cert.id not in keep:
                utm.text(f"cert delete cert id {cert.id}")
                removed.append(cert.name)
                steps.append(f"altes Zertifikat {cert.name} (ID {cert.id}) gelöscht")
        return removed

    # --- Prüfung ---

    def verify(self, bundle: CertificateBundle, assignment: Assignment) -> Result:
        services = self.services(assignment)
        details = []
        try:
            with self.connect() as utm:
                certs = self.list_certs(utm)
                leaf = self.find(certs, subject_key_identifier(bundle.certificate()))
                if leaf is None:
                    return Result(False, "Prüfung fehlgeschlagen: Das Zertifikat ist nicht auf der UTM.")
                for service in services:
                    value = self.read_value(utm, service)
                    expected = leaf.name if service.by_name else str(leaf.id)
                    if value != expected:
                        return Result(False, f"Prüfung fehlgeschlagen: {service.label} nutzt "
                                      f"{self.describe(value, certs, service.by_name)} statt {leaf.name}.")
                    details.append(f"{service.label}: nutzt {leaf.name}")
        except UtmError as exc:
            return Result(False, f"Prüfung fehlgeschlagen: {exc}")
        host = assignment.verify_host or (self.config.host if assignment.webui else "")
        if not host:
            return Result(True, "Zuweisung auf der UTM geprüft (keine TLS-Prüfung eingerichtet).", details)
        tls = check_served_certificate(host, assignment.verify_port, bundle.fingerprint_sha256,
                                       assignment.verify_servername or None, protocol=assignment.verify_protocol)
        return Result(tls.ok, tls.message, details + tls.details)

    # --- Rücksprung ---

    def rollback(self, backup: dict, assignment: Assignment) -> Result:
        """Stellt so viel wie möglich wieder her; ein einzelner Fehler bricht nicht alles ab."""
        steps: list[str] = []
        errors: list[str] = []
        values: dict = backup.get("values", {})
        by_variable = {s.variable: s for s in SERVICES.values()}
        try:
            with self.connect() as utm:
                apps = set()
                for variable, value in values.items():
                    service = by_variable.get(variable)
                    if service is None:
                        continue
                    try:
                        if self.read_value(utm, service) != value:
                            self.write_value(utm, service, value)
                            apps.add(service.app)
                            steps.append(f"{service.label}: alter Wert „{value or '(keins)'}“ wiederhergestellt")
                    except UtmError as exc:
                        errors.append(f"{service.label}: {exc}")
                self.restart(utm, apps, steps)
                if apps:
                    try:
                        self.save_config(utm, steps)
                    except UtmError as exc:
                        errors.append(str(exc))
                imported = set(backup.get("imported", []))
                for cert in self.list_certs(utm):
                    if cert.id in imported and not cert.used_by:
                        try:
                            utm.text(f"cert delete cert id {cert.id}")
                            steps.append(f"neu importiertes Zertifikat {cert.name} (ID {cert.id}) wieder gelöscht")
                        except UtmError as exc:
                            errors.append(str(exc))
        except UtmError as exc:
            errors.append(str(exc))
        if errors:
            steps.extend(f"Fehler: {e}" for e in errors)
            return Result(False, f"Rücksprung unvollständig: {errors[0]}", steps)
        return Result(True, "Vorheriger Stand wiederhergestellt.", steps)

    # --- Aufräumen ---

    def cleanup(self, bundle: CertificateBundle | None, assignment: Assignment) -> Result:
        steps: list[str] = []
        try:
            with self.connect() as utm:
                removed = self._remove_unused(utm, keep=set(), steps=steps)
                for cert in self.list_certs(utm):
                    if cert.name.startswith(NAME_PREFIX) and cert.used_by:
                        steps.append(f"{cert.name} (ID {cert.id}) bleibt, wird noch genutzt von: "
                                     f"{', '.join(cert.used_by)}")
        except UtmError as exc:
            return Result(False, f"Aufräumen fehlgeschlagen: {exc}", steps)
        if not removed:
            steps.append("keine ungenutzten CertPilot-Zertifikate auf der UTM")
        return Result(True, f"{len(removed)} ungenutzte(s) CertPilot-Zertifikat(e) auf der UTM gelöscht.", steps)
