"""Zielmodul „Microsoft Exchange“: Zertifikat per PowerShell-Remoting (WinRM, Kerberos) einspielen.

Kein zusätzlicher Dienst auf dem Exchange-Server: CertPilot nutzt den
vorhandenen WinRM-Dienst (Port 5985) und den Remoting-Endpunkt von Exchange
im IIS (Port 80, /PowerShell, wie die Exchange-Verwaltungsshell). Beide nur
mit Kerberos, jede Nachricht verschlüsselt (siehe modules/common/winrm.py
und api.py, dort auch, warum es zwei Sitzungen sind).

Ablauf einer Verteilung (deploy):
  1. Stand lesen: Zertifikate, HTTPS-Bindung von „Default Web Site“ (IIS),
     Standardzertifikat für SMTP, Zertifikatsnamen für IMAP/POP
  2. Zertifikat als PFX in den Computerspeicher importieren (Anzeigename
     „CertPilot <Name> bis <Datum>“), Zwischenzertifikate in „Zwischenzertifizierungsstellen“.
     Ist es schon da (gleicher Thumbprint), wird das vorhandene benutzt.
  3. Enable-ExchangeCertificate für die gewählten Dienste (IIS, SMTP, IMAP, POP)
  4. IMAP/POP: X509CertificateName setzen und die Dienste neu starten
  5. ältere CertPilot-Zertifikate ohne Dienste löschen (das direkt
     vorherige bleibt für den Rücksprung)
verify():   Bindung und SMTP-Zertifikat erneut lesen, per TLS prüfen,
            auf Wunsch auch den Reverse-Proxy vergleichen
rollback(): vorherige Zertifikate wieder für die Dienste einschalten, das neue löschen
cleanup():  beim Löschen einer Zuweisung ungenutzte CertPilot-Zertifikate entfernen

Getestet mit Exchange Server SE auf Windows Server 2019. Doku: docs/module/exchange.md
"""

import secrets
import time
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certpilot.core import formats
from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import DeployResult, Result, TargetModule
from certpilot.modules.common.tls import check_served_certificate
from certpilot.modules.common.winrm import WinRm, WinRmError
from certpilot.modules.fields import ModuleConfig, field
from certpilot.modules.targets.exchange.api import SERVICE_NAMES, ExCert, ExchangeApi, ExState

# Anzeigenamen der Zertifikate, die CertPilot importiert, beginnen so. Nur solche löscht CertPilot wieder.
NAME_PREFIX = "CertPilot "
# Nach iisreset oder Bindungswechsel ist der Exchange-Endpunkt kurz nicht erreichbar.
READY_TIMEOUT = 240.0
READY_RETRY_EVERY = 10.0
TRANSIENT_MARKERS = ("code: 503", "code: 502", "service unavailable", "access denied", "keine antwort",
                     "keine verbindung", "connection reset", "connection aborted", "remote end closed")


def transient(exc: Exception) -> bool:
    """Vorübergehender Fehler (IIS startet neu), bei dem sich erneutes Verbinden lohnt?"""
    text = str(exc).lower()
    return any(marker in text for marker in TRANSIENT_MARKERS)


class Config(ModuleConfig):
    host: str = field(
        "Server (FQDN)", "Vollständiger Name des Exchange-Servers im Active Directory. Kerberos braucht den "
        "Namen, keine IP-Adresse.", placeholder="exchange.ad.example.org", min_length=1)
    address: str = field(
        "Verbindungsadresse (optional)", "Nur wenn der Name vom CertPilot-Host aus nicht auflösbar ist: IP-Adresse "
        "für die Verbindung. Kerberos nutzt trotzdem den Namen oben.", default="", placeholder="192.0.2.25")
    port: int = field("WinRM-Port", "Standard 5985 (HTTP, Nachrichten per Kerberos verschlüsselt).",
                      default=5985, ge=1, le=65535)
    exchange_port: int = field(
        "Exchange-PowerShell-Port", "Port des Exchange-Endpunkts /PowerShell im IIS. Standard 80 (HTTP, "
        "Nachrichten per Kerberos verschlüsselt), wie bei der Exchange-Verwaltungsshell.",
        default=80, ge=1, le=65535)
    realm: str = field(
        "Kerberos-Realm", "AD-Domäne in Großbuchstaben. Leer: aus dem Servernamen abgeleitet.", default="",
        placeholder="AD.EXAMPLE.ORG")
    kdc: str = field(
        "Domänencontroller (optional)", "Kommagetrennt. Leer: werden per DNS gesucht (SRV-Einträge der Domäne).",
        default="", placeholder="dc1.ad.example.org, dc2.ad.example.org")
    username: str = field("Benutzer", "Domänenbenutzer, siehe Doku-Seite (lokaler Administrator auf dem Server "
                          "und Exchange-Rollengruppe „Server Management“).", default="certpilot", min_length=1)
    password: str = field("Passwort", secret=True, min_length=1)


class Assignment(ModuleConfig):
    service_iis: bool = field("Dienst IIS", "Outlook im Web, ECP, ActiveSync, EWS, Autodiscover, MAPI/HTTP "
                              "(HTTPS-Bindung der „Default Web Site“).", default=True)
    service_smtp: bool = field("Dienst SMTP", "Wird Standardzertifikat für SMTP (STARTTLS).", default=True)
    service_imap: bool = field("Dienst IMAP", "Nur wenn IMAP genutzt wird. Startet die IMAP-Dienste neu.",
                               default=False)
    service_pop: bool = field("Dienst POP", "Nur wenn POP3 genutzt wird. Startet die POP3-Dienste neu.",
                              default=False)
    service_backend: bool = field(
        "Exchange Back End (Port 444)", "HTTPS-Bindung der IIS-Site „Exchange Back End“, über die der "
        "Exchange-Frontend intern weiterleitet. Exchange stellt sie nie selbst um. Standard dort ist das "
        "selbstsignierte Zertifikat „Microsoft Exchange“. Nur einschalten, wenn dort ein eigenes Zertifikat "
        "gebunden ist, das ersetzt werden soll.", default=False)
    restart_iis: bool = field(
        "IIS danach neu starten (iisreset)", "Optional. Am Ende des Verteilens „iisreset /noforce“. Trennt alle "
        "Clients (Outlook, ActiveSync) für etwa 10 bis 30 Sekunden. Normalerweise nicht nötig: Das neue "
        "Zertifikat gilt sofort für neue Verbindungen. Nicht im Trockenlauf.", default=False)
    mail_name: str = field(
        "IMAP/POP: Zertifikatsname", "Name, den das Zertifikat abdeckt und unter dem IMAP/POP erreichbar sind "
        "(X509CertificateName). Leer: der erste Name des Zertifikats ohne Platzhalter.", default="",
        placeholder="mail.example.org")
    remove_old: bool = field("Alte CertPilot-Zertifikate löschen",
                             "Ältere, von CertPilot importierte Zertifikate entfernen, die nicht mehr an IIS, SMTP "
                             "oder Exchange Back End hängen. Das direkt vorherige bleibt für den Rücksprung.",
                             default=True)
    verify_tls: bool = field("Per TLS prüfen", "Nach dem Verteilen prüfen, ob der Exchange-Server das neue "
                             "Zertifikat ausliefert.", default=True)
    verify_host: str = field("Prüfen: Adresse", "Leer: der Servername.", default="")
    verify_port: int = field("Prüfen: Port", "HTTPS des Exchange-Servers.", default=443, ge=1, le=65535)
    verify_servername: str = field("Prüfen: Servername (SNI)", "Leer: die Adresse.", default="",
                                   placeholder="mail.example.org")
    verify_smtp: bool = field(
        "SMTP per STARTTLS prüfen", "Zusätzlich Port 25 prüfen. Exchange liefert dort das Zertifikat, das zum "
        "FQDN des Empfangsconnectors passt – siehe Doku-Seite.", default=False)
    proxy_check: bool = field(
        "Reverse-Proxy vergleichen", "Prüfen, ob der Reverse-Proxy vor Exchange dasselbe Zertifikat ausliefert "
        "wie der Exchange-Server. Der Proxy bekommt es über eine eigene Zuweisung (z. B. Apache).", default=False)
    proxy_host: str = field("Reverse-Proxy: Adresse", "Name oder IP des Proxys.", default="",
                            placeholder="192.0.2.10")
    proxy_port: int = field("Reverse-Proxy: Port", default=443, ge=1, le=65535)
    proxy_servername: str = field("Reverse-Proxy: Servername (SNI)", "Name, unter dem Exchange von außen "
                                  "erreichbar ist.", default="", placeholder="mail.example.org")


def services_of(assignment: Assignment) -> list[str]:
    return [s for s in ("iis", "smtp", "imap", "pop") if getattr(assignment, f"service_{s}")]


def thumbprint(bundle: CertificateBundle) -> str:
    """So zeigt Windows ein Zertifikat an: SHA-1 über DER, Großbuchstaben."""
    return bundle.certificate().fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303 - Kennung, keine Signatur


def common_name(bundle: CertificateBundle) -> str:
    names = bundle.certificate().subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(names[0].value) if names else (bundle.names[0] if bundle.names else "Zertifikat")


def friendly_name(bundle: CertificateBundle) -> str:
    return f"{NAME_PREFIX}{common_name(bundle)} bis {bundle.not_after:%Y-%m-%d}"


def default_mail_name(bundle: CertificateBundle) -> str:
    return next((n for n in bundle.names if not n.startswith("*.")), "")


def covers(bundle: CertificateBundle, name: str) -> bool:
    name = name.lower().rstrip(".")
    for entry in (n.lower() for n in bundle.names):
        if entry == name or (entry.startswith("*.") and "." in name and name.split(".", 1)[1] == entry[2:]):
            return True
    return False


class Module(TargetModule):
    name = "Microsoft Exchange"
    description = ("Spielt das Zertifikat per PowerShell-Remoting (WinRM, nur Kerberos, verschlüsselt) auf einen "
                   "Exchange-Server ein und schaltet es für IIS, SMTP und auf Wunsch IMAP/POP ein. Prüft per TLS "
                   "und vergleicht auf Wunsch mit dem Reverse-Proxy.")
    version = "1.0"
    docs = "module/exchange.md"
    Config = Config
    Assignment = Assignment
    supports_dry_run = True
    supports_rollback = True
    supports_cleanup = True

    # --- Hilfen ---

    def winrm(self) -> WinRm:
        c = self.config
        return WinRm(c.host, c.username, c.password, port=c.port, realm=c.realm, kdc=c.kdc, address=c.address)

    def exchange_endpoint(self) -> WinRm:
        c = self.config
        return WinRm(c.host, c.username, c.password, port=c.exchange_port, realm=c.realm, kdc=c.kdc,
                     address=c.address, path="PowerShell", configuration_name="Microsoft.Exchange")

    @contextmanager
    def connect(self) -> Iterator[ExchangeApi]:
        with ExitStack() as stack:
            win = stack.enter_context(self.winrm().session())
            try:
                ex = stack.enter_context(self.exchange_endpoint().session())
            except WinRmError as exc:
                raise WinRmError(f"Exchange-Endpunkt /PowerShell (Port {self.config.exchange_port}): {exc}") from exc
            yield ExchangeApi(win, ex)

    @contextmanager
    def connect_when_ready(self) -> Iterator[tuple[ExchangeApi, ExState]]:
        """Wie connect(), wartet aber, bis Exchange wieder antwortet (nach iisreset oder Bindungswechsel).

        Während IIS neu startet, liefert der Exchange-Endpunkt kurz 503 oder „Access
        Denied“. Für die Prüfung und den Rücksprung direkt nach dem Verteilen wird
        deshalb bis zu READY_TIMEOUT Sekunden lang erneut verbunden. Liefert zusätzlich
        den gelesenen Stand.
        """
        deadline = time.monotonic() + READY_TIMEOUT
        while True:
            stack = ExitStack()
            try:
                api = stack.enter_context(self.connect())
                state = api.state()
            except WinRmError as exc:
                stack.close()
                if not transient(exc) or time.monotonic() >= deadline:
                    raise
                time.sleep(READY_RETRY_EVERY)
                continue
            with stack:
                yield api, state
            return

    def validate_config(self) -> list[str]:
        return self.winrm().problems()

    def validate_assignment(self, assignment: Assignment) -> list[str]:
        errors = []
        if not services_of(assignment) and not assignment.service_backend:
            errors.append("Mindestens einen Dienst wählen (IIS, SMTP, IMAP, POP oder Exchange Back End).")
        if assignment.proxy_check and not assignment.proxy_host.strip():
            errors.append("Für den Vergleich mit dem Reverse-Proxy dessen Adresse eintragen.")
        return errors

    @staticmethod
    def _services(cert: ExCert) -> str:
        return ", ".join(cert.services) or "keine Dienste"

    def _mail_name(self, bundle: CertificateBundle, assignment: Assignment) -> str:
        name = assignment.mail_name.strip() or default_mail_name(bundle)
        if not name:
            raise WinRmError("Für IMAP/POP einen Zertifikatsnamen eintragen (z. B. mail.example.org): Das "
                             "Zertifikat enthält nur Platzhalter-Namen.")
        if not covers(bundle, name):
            raise WinRmError(f"Das Zertifikat gilt nicht für „{name}“ (enthält: {', '.join(bundle.names)}).")
        return name

    # --- Verbindungstest ---

    def test_connection(self) -> Result:
        try:
            with self.connect() as api:
                info = api.info()
        except WinRmError as exc:
            return Result(False, str(exc))
        state: ExState = info["state"]
        details = [f"Server: {info.get('fqdn') or info.get('computer')} (Exchange {info.get('version', '?')})",
                   f"angemeldet als: {info.get('user', '?')} – Kerberos, Nachrichten verschlüsselt",
                   f"WinRM (Port {self.config.port}) und Exchange-Endpunkt /PowerShell "
                   f"(Port {self.config.exchange_port}) erreichbar"]
        iis = state.cert(state.iis)
        details.append(f"IIS (Default Web Site, 443): {iis.label if iis else state.iis or 'keine Bindung'}")
        smtp = state.cert(state.smtp)
        details.append(f"SMTP-Standardzertifikat: {smtp.label if smtp else state.smtp or 'keins'}")
        backend = state.cert(state.backend)
        details.append("Exchange Back End (444): "
                       f"{backend.label if backend else state.backend or 'keine HTTPS-Bindung gefunden'}")
        for site, binding, bound_tp in state.bound:
            if (site, bound_tp) not in (("Default Web Site", state.iis), ("Exchange Back End", state.backend)):
                cert = state.cert(bound_tp)
                details.append(f"Weitere HTTPS-Bindung „{site}“ {binding}: {cert.label if cert else bound_tp} "
                               "(stellt CertPilot nicht um)")
        details.append(f"{len(state.certs)} Zertifikat(e) auf dem Server:")
        for cert in state.certs:
            details.append(f"{cert.label}, gültig bis {cert.not_after}: {self._services(cert)}")
        details.extend(f"Hinweis: {note}" for note in state.notes)
        return Result(True, "Verbindung erfolgreich.", details)

    # --- Verteilung ---

    def deploy(self, bundle: CertificateBundle, assignment: Assignment, dry_run: bool = False) -> DeployResult:
        steps: list[str] = []
        backup: dict = {}
        tp = thumbprint(bundle)
        name = friendly_name(bundle)
        services = services_of(assignment)
        labels = ", ".join([*(SERVICE_NAMES[s] for s in services),
                            *(["Exchange Back End"] if assignment.service_backend else [])])
        if isinstance(bundle.private_key(), ec.EllipticCurvePrivateKey):
            steps.append("Hinweis: Das Zertifikat hat einen EC-Schlüssel. Exchange nutzt ECC nur, wenn die "
                         "Unterstützung eingeschaltet ist. Sicherer ist ein RSA-Schlüssel (siehe Doku-Seite).")
        try:
            mail_name = self._mail_name(bundle, assignment) if {"imap", "pop"} & set(services) else ""
            with self.connect() as api:
                state = api.state()
                self._describe(state, steps)
                existing = state.cert(tp)

                if dry_run:
                    steps.append(f"Zertifikat ist schon vorhanden: {existing.label}" if existing else
                                 f"würde Zertifikat als „{name}“ importieren (Thumbprint {tp})")
                    steps.append(f"würde es für {labels} einschalten")
                    if assignment.restart_iis:
                        steps.append("würde danach IIS neu starten (iisreset /noforce)")
                    if assignment.service_backend and not state.backend:
                        steps.append("Achtung: Die Site „Exchange Back End“ hat keine HTTPS-Bindung auf Port 444.")
                    if mail_name:
                        steps.append(f"würde IMAP/POP auf „{mail_name}“ stellen und die Dienste neu starten")
                    return DeployResult(True, "Trockenlauf erfolgreich: Anmeldung per Kerberos und Zugriff auf "
                                        "Exchange funktionieren.", steps)

                backup = {"thumbprint": tp, "iis": state.iis, "smtp": state.smtp, "services": services}
                if "imap" in services:
                    backup["imap"] = state.imap
                if "pop" in services:
                    backup["pop"] = state.pop
                if assignment.service_backend:
                    backup["backend"] = state.backend
                if existing is None:
                    password = secrets.token_urlsafe(24)
                    pfx = formats.render("pkcs12", bundle, {"password": password, "legacy": True})["certificate.pfx"]
                    imported = api.import_pfx(pfx, password, name)
                    if imported != tp:
                        raise WinRmError(f"Nach dem Import meldet der Server den Thumbprint {imported}, erwartet "
                                         f"war {tp}.")
                    backup["imported"] = True
                    steps.append(f"Zertifikat als „{name}“ importiert (Thumbprint {tp})")
                else:
                    steps.append(f"Zertifikat ist schon vorhanden: {existing.label}")

                if services:
                    api.enable(tp, services)
                    steps.append(f"für {', '.join(SERVICE_NAMES[s] for s in services)} eingeschaltet")
                if assignment.service_backend and state.backend != tp:
                    api.set_backend(tp)
                    steps.append("Exchange Back End (Port 444) auf das neue Zertifikat umgestellt")
                for protocol in ("imap", "pop"):
                    if protocol in services and getattr(state, protocol) != mail_name:
                        api.set_mail_name(protocol, mail_name)
                        steps.append(f"{SERVICE_NAMES[protocol]}: Zertifikatsname „{mail_name}“, Dienste neu "
                                     "gestartet")

                after = api.state()
                if "iis" in services and after.iis != tp:
                    raise WinRmError(f"Die HTTPS-Bindung der Default Web Site zeigt noch auf {after.iis or 'nichts'}.")
                if "smtp" in services and after.smtp != tp:
                    raise WinRmError(f"Das SMTP-Standardzertifikat ist noch {after.smtp or 'leer'}.")
                if assignment.service_backend and after.backend != tp:
                    raise WinRmError("Die HTTPS-Bindung von „Exchange Back End“ zeigt noch auf "
                                     f"{after.backend or 'nichts'}.")
                if assignment.remove_old:
                    keep = {tp, backup["iis"], backup["smtp"], backup.get("backend", "")}
                    self._remove_unused(api, after, keep, steps)
                if assignment.restart_iis:
                    # Ganz am Ende: Der iisreset beendet auch die Sitzung am Exchange-Endpunkt (/PowerShell).
                    # Ein Fehler hier macht die Verteilung nicht rückgängig, das Zertifikat ist schon umgestellt.
                    try:
                        if api.restart_iis():
                            steps.append("IIS neu gestartet (iisreset /noforce)")
                        else:
                            steps.append("Achtung: IIS neu gestartet, antwortet aber noch nicht. Bitte prüfen.")
                    except WinRmError as exc:
                        steps.append(f"Achtung: iisreset fehlgeschlagen: {exc}. Bitte IIS auf dem Server prüfen.")
        except WinRmError as exc:
            return DeployResult(False, str(exc), steps, backup)
        return DeployResult(True, f"Zertifikat auf dem Exchange-Server eingespielt und für {labels} eingeschaltet.",
                            steps, backup)

    @staticmethod
    def _describe(state: ExState, steps: list[str]) -> None:
        iis, smtp = state.cert(state.iis), state.cert(state.smtp)
        steps.append(f"bisher IIS: {iis.label if iis else state.iis or 'keine Bindung'}")
        steps.append(f"bisher SMTP: {smtp.label if smtp else state.smtp or 'keins'}")
        backend = state.cert(state.backend)
        steps.append(f"bisher Exchange Back End: {backend.label if backend else state.backend or 'keine Bindung'}")

    def _remove_unused(self, api: ExchangeApi, state: ExState, keep: set[str], steps: list[str]) -> list[str]:
        """Löscht CertPilot-Zertifikate, die an keiner HTTPS-Bindung hängen, nicht SMTP-Standard und nicht in keep sind.

        Die Dienstliste von Exchange taugt dafür nicht: Ein ersetztes Zertifikat
        behält dort oft „SMTP“, obwohl es nicht mehr benutzt wird. Ein Fehler beim
        Löschen lässt die Verteilung nicht scheitern.
        """
        removed = []
        for cert in state.certs:
            if (cert.name.startswith(NAME_PREFIX) and cert.thumbprint not in keep
                    and cert.thumbprint not in (state.iis, state.smtp, state.backend)
                    and cert.thumbprint not in {tp for _, _, tp in state.bound}):
                try:
                    api.remove(cert.thumbprint)
                except WinRmError as exc:
                    steps.append(f"altes Zertifikat {cert.label} nicht gelöscht: {exc}")
                    continue
                steps.append(f"altes Zertifikat {cert.label} gelöscht")
                removed.append(cert.thumbprint)
        return removed

    # --- Prüfung ---

    def verify(self, bundle: CertificateBundle, assignment: Assignment) -> Result:
        tp = thumbprint(bundle)
        services = services_of(assignment)
        try:
            with self.connect_when_ready() as (_api, state):
                pass
        except WinRmError as exc:
            return Result(False, f"Prüfung fehlgeschlagen: {exc}")
        cert = state.cert(tp)
        if cert is None:
            return Result(False, f"Prüfung fehlgeschlagen: Das Zertifikat (Thumbprint {tp}) ist nicht auf dem Server.")
        if "iis" in services and state.iis != tp:
            current = state.cert(state.iis)
            return Result(False, "Prüfung fehlgeschlagen: IIS nutzt noch "
                          f"{current.label if current else state.iis or 'kein Zertifikat'}.")
        if "smtp" in services and state.smtp != tp:
            current = state.cert(state.smtp)
            return Result(False, "Prüfung fehlgeschlagen: SMTP nutzt noch "
                          f"{current.label if current else state.smtp or 'kein Zertifikat'}.")
        if assignment.service_backend and state.backend != tp:
            current = state.cert(state.backend)
            return Result(False, "Prüfung fehlgeschlagen: Exchange Back End (Port 444) nutzt noch "
                          f"{current.label if current else state.backend or 'kein Zertifikat'}.")
        details = [f"{cert.label}: {self._services(cert)}"]
        host = assignment.verify_host or self.config.address or self.config.host
        if assignment.verify_tls:
            tls = check_served_certificate(host, assignment.verify_port, bundle.fingerprint_sha256,
                                           assignment.verify_servername or None, attempts=5, delay=3.0,
                                           protocol="tls")
            details += [tls.message, *tls.details]
            if not tls.ok:
                return Result(False, tls.message, details)
        if assignment.verify_smtp:
            smtp = check_served_certificate(host, 25, bundle.fingerprint_sha256, assignment.verify_servername or None,
                                            attempts=3, delay=3.0, protocol="smtp")
            details.append(smtp.message)
            if not smtp.ok:
                return Result(False, smtp.message, details)
        if assignment.proxy_check:
            proxy = check_served_certificate(assignment.proxy_host, assignment.proxy_port, bundle.fingerprint_sha256,
                                             assignment.proxy_servername or None, attempts=3, delay=3.0,
                                             protocol="tls")
            if not proxy.ok:
                message = (f"Reverse-Proxy passt nicht zum Exchange-Server: "
                           f"{proxy.message.removeprefix('Prüfung fehlgeschlagen: ')} Zuweisung des Proxys "
                           "prüfen (gleiches Zertifikat, verteilt und neu geladen).")
                details.append(message)
                return Result(False, message, details)
            details.append(f"Reverse-Proxy {assignment.proxy_host}:{assignment.proxy_port} liefert dasselbe "
                           "Zertifikat wie der Exchange-Server.")
        checks = ["Zuordnung auf dem Server"]
        if assignment.verify_tls:
            checks.append("TLS")
        if assignment.verify_smtp:
            checks.append("SMTP")
        if assignment.proxy_check:
            checks.append("Reverse-Proxy")
        return Result(True, f"Exchange liefert das neue Zertifikat aus (geprüft: {', '.join(checks)}).", details)

    # --- Rücksprung ---

    def rollback(self, backup: dict, assignment: Assignment) -> Result:
        """Stellt so viel wie möglich wieder her; ein einzelner Fehler bricht nicht alles ab."""
        steps: list[str] = []
        errors: list[str] = []
        new = str(backup.get("thumbprint") or "")
        try:
            with self.connect_when_ready() as (api, state):
                wanted: dict[str, list[str]] = {}
                for service in ("iis", "smtp"):
                    old = str(backup.get(service) or "")
                    if not old or old == new or service not in backup.get("services", []):
                        continue
                    if state.cert(old) is None:
                        errors.append(f"{SERVICE_NAMES[service]}: das vorherige Zertifikat ({old[:8]}…) gibt es "
                                      "nicht mehr")
                        continue
                    wanted.setdefault(old, []).append(service)
                for old, services in wanted.items():
                    try:
                        api.enable(old, services)
                        steps.append(f"{', '.join(SERVICE_NAMES[s] for s in services)}: zurück auf "
                                     f"{state.cert(old).label}")
                    except WinRmError as exc:
                        errors.append(str(exc))
                old_backend = str(backup.get("backend") or "")
                if old_backend and old_backend != state.backend:
                    try:
                        api.set_backend(old_backend)
                        steps.append(f"Exchange Back End: zurück auf {old_backend[:8]}…")
                    except WinRmError as exc:
                        errors.append(f"Exchange Back End: {exc}")
                for protocol in ("imap", "pop"):
                    if protocol in backup and backup[protocol] != getattr(state, protocol):
                        try:
                            api.set_mail_name(protocol, backup[protocol])
                            steps.append(f"{SERVICE_NAMES[protocol]}: Zertifikatsname zurück auf "
                                         f"„{backup[protocol] or '(leer)'}“")
                        except WinRmError as exc:
                            errors.append(str(exc))
                if backup.get("imported") and new:
                    after = api.state()
                    if after.cert(new) and new not in (after.iis, after.smtp, after.backend):
                        try:
                            api.remove(new)
                            steps.append(f"neu importiertes Zertifikat ({new[:8]}…) wieder gelöscht")
                        except WinRmError as exc:
                            steps.append(f"neu importiertes Zertifikat bleibt: {exc}")
                    elif after.cert(new):
                        steps.append("neu importiertes Zertifikat bleibt (noch in Benutzung)")
        except WinRmError as exc:
            errors.append(str(exc))
        if errors:
            steps.extend(f"Fehler: {e}" for e in errors)
            return Result(False, f"Rücksprung unvollständig: {errors[0]}", steps)
        return Result(True, "Vorheriger Stand wiederhergestellt.", steps)

    # --- Aufräumen ---

    def cleanup(self, bundle: CertificateBundle | None, assignment: Assignment) -> Result:
        steps: list[str] = []
        try:
            with self.connect() as api:
                state = api.state()
                removed = self._remove_unused(api, state, set(), steps)
                for cert in state.certs:
                    if cert.name.startswith(NAME_PREFIX) and cert.thumbprint not in removed:
                        steps.append(f"{cert.label} bleibt (an IIS oder Exchange Back End gebunden oder SMTP-Standard)")
        except WinRmError as exc:
            return Result(False, f"Aufräumen fehlgeschlagen: {exc}", steps)
        if not removed:
            steps.append("keine ungenutzten CertPilot-Zertifikate auf dem Server")
        return Result(True, f"{len(removed)} ungenutzte(s) CertPilot-Zertifikat(e) gelöscht.", steps)
