"""Zielmodul „Synology DSM“: Zertifikat über die Web-API auf eine Synology-NAS bringen.

DSM kann ein Zertifikat nicht exportieren. Damit ein Rücksprung möglich bleibt,
ersetzt CertPilot ein Zertifikat nie direkt, sondern importiert es neu und
hängt die Dienste um:

Ablauf einer Verteilung (deploy):
  1. anmelden, Zertifikatsliste lesen
  2. Quellen bestimmen: das bisherige Zertifikat (Standardzertifikat oder per
     Beschreibung gewählt) und ältere, von CertPilot importierte Zertifikate
     für denselben Namen
  3. Zertifikat mit Kette als neues Zertifikat importieren (Beschreibung
     „CertPilot: <Name> bis <Datum>“), optional als Standardzertifikat. Ist es
     schon da (gleiche Beschreibung), wird das vorhandene benutzt.
  4. die gewählten Dienste der Quellen auf das neue Zertifikat umhängen. Die
     alten Zuordnungen kommen in die Sicherung für den Rücksprung.
  5. ältere CertPilot-Zertifikate für denselben Namen löschen, die keinen
     Dienst mehr haben (das direkt vorherige bleibt für den Rücksprung)
verify():   Zuordnungen erneut lesen, per TLS den Fingerprint prüfen
rollback(): Dienste zurückhängen, Standardzertifikat zurücksetzen, das neue
            Zertifikat wieder löschen
cleanup():  beim Löschen einer Zuweisung ungenutzte CertPilot-Zertifikate entfernen

Getestet mit DSM 7.4. Doku: docs/module/synology.md
"""

import json
from dataclasses import dataclass, field as dc_field
from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import NameOID

from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import DeployResult, Result, TargetModule
from certpilot.modules.common.ssh import _host_path
from certpilot.modules.common.tls import PROTOCOL_CHOICES, PROTOCOL_HELP, Protocol, check_served_certificate
from certpilot.modules.fields import ModuleConfig, field
from certpilot.modules.targets.synology.dsm import DsmClient, DsmConnection, DsmError

# Beschreibungen der Zertifikate, die CertPilot importiert, beginnen so. Nur solche löscht CertPilot wieder.
DESC_PREFIX = "CertPilot: "
FINGERPRINT_FILE = "tls_fingerprints.json"


class Config(ModuleConfig):
    host: str = field("NAS", "DNS-Name oder IP-Adresse der NAS.", placeholder="192.0.2.10", min_length=1)
    port: int = field("HTTPS-Port", "Port der DSM-Oberfläche (Standard 5001).", default=5001, ge=1, le=65535)
    username: str = field("Benutzer", "Eigener Benutzer in der Gruppe „administrators“, z. B. „certpilot“.",
                          default="certpilot", min_length=1)
    password: str = field("Passwort", secret=True, min_length=1)
    otp_secret: str = field(
        "TOTP-Geheimnis (optional)", "Nur wenn der Benutzer Zwei-Faktor-Authentifizierung nutzt: das Geheimnis "
        "aus der Einrichtung (Base32-Text unter dem QR-Code). Empfohlen ist ein Benutzer ohne 2FA, der nur vom "
        "Docker-Host aus zugreifen darf.", default="", secret=True)


class Assignment(ModuleConfig):
    source: str = field(
        "Bisheriges Zertifikat", "Beschreibung des Zertifikats auf der NAS, dessen Dienste das neue Zertifikat "
        "übernimmt. Leer: das aktuelle Standardzertifikat.", default="")
    services: str = field(
        "Nur diese Dienste", "Kommagetrennte Dienstnamen wie in DSM angezeigt, z. B. „DSM Desktop Service, FTPS“. "
        "Leer: alle Dienste des bisherigen Zertifikats.", default="")
    as_default: bool = field("Als Standardzertifikat festlegen",
                             "DSM nutzt das Standardzertifikat für neue Dienste und alles ohne eigene Zuordnung.",
                             default=True)
    verify_tls: bool = field("Per TLS prüfen", "Nach dem Verteilen prüfen, ob die NAS das neue Zertifikat "
                             "ausliefert.", default=True)
    verify_host: str = field("Prüfen: Adresse", "Leer: die Adresse der NAS.", default="")
    verify_port: int = field("Prüfen: Port", "0 = HTTPS-Port der NAS.", default=0, ge=0, le=65535)
    verify_servername: str = field("Prüfen: Servername (SNI)", "Nur nötig, wenn die NAS unter mehreren Namen "
                                   "verschiedene Zertifikate ausliefert.", default="")
    verify_protocol: Protocol = field("Prüfen: Protokoll", PROTOCOL_HELP, default="auto", choices=PROTOCOL_CHOICES)


@dataclass
class NasCert:
    id: str
    desc: str
    common_name: str
    is_default: bool
    services: list[dict] = dc_field(default_factory=list)

    @property
    def label(self) -> str:
        return f"„{self.desc or self.common_name or self.id}“"


def parse_certs(entries: list[dict]) -> list[NasCert]:
    certs = []
    for entry in entries:
        if not entry.get("id"):
            continue
        subject = entry.get("subject") if isinstance(entry.get("subject"), dict) else {}
        services = [s for s in entry.get("services") or [] if isinstance(s, dict)]
        certs.append(NasCert(str(entry["id"]), str(entry.get("desc") or ""), str(subject.get("common_name") or ""),
                             bool(entry.get("is_default")), services))
    return certs


def common_name(cert: x509.Certificate) -> str:
    names = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    return str(names[0].value) if names else "Zertifikat"


def service_name(service: dict) -> str:
    return str(service.get("display_name") or service.get("service") or "?")


def service_key(service: dict) -> tuple[str, str]:
    return str(service.get("subscriber", "")), str(service.get("service", ""))


def parse_service_filter(value: str) -> set[str]:
    return {part.strip().casefold() for part in value.split(",") if part.strip()}


def matches(service: dict, wanted: set[str]) -> bool:
    if not wanted:
        return True
    return service_name(service).casefold() in wanted or str(service.get("service", "")).casefold() in wanted


class Module(TargetModule):
    name = "Synology DSM"
    description = ("Importiert das Zertifikat über die DSM-API auf eine Synology-NAS und hängt die Dienste "
                   "(DSM-Oberfläche, FTPS, WebDAV …) um. Prüft danach per TLS.")
    version = "1.0"
    docs = "module/synology.md"
    Config = Config
    Assignment = Assignment
    supports_dry_run = True
    supports_rollback = True
    supports_cleanup = True

    # --- Hilfen ---

    @property
    def fingerprint_file(self) -> Path:
        return self.context.work_dir / FINGERPRINT_FILE

    def trusted_fingerprints(self) -> set[str]:
        try:
            data = json.loads(self.fingerprint_file.read_text())
        except (OSError, ValueError):
            return set()
        return {str(f).upper() for f in data} if isinstance(data, list) else set()

    def trust_fingerprint(self, fingerprint: str) -> None:
        known = self.trusted_fingerprints()
        if fingerprint.upper() in known:
            return
        known.add(fingerprint.upper())
        self.fingerprint_file.parent.mkdir(parents=True, exist_ok=True)
        self.fingerprint_file.write_text(json.dumps(sorted(known), indent=1))

    def connect(self, learn: bool = False) -> DsmConnection:
        client = DsmClient(self.config.host, self.config.port, self.config.username, self.config.password,
                           trusted=self.trusted_fingerprints(), learn=learn, otp_secret=self.config.otp_secret,
                           fingerprint_file=_host_path(self.fingerprint_file))
        if client.new_fingerprint:
            self.trust_fingerprint(client.served_fingerprint)
        return client

    @staticmethod
    def list_certs(dsm: DsmConnection) -> list[NasCert]:
        return parse_certs(dsm.list_certs())

    def import_desc(self, bundle: CertificateBundle) -> str:
        # Der kurze Fingerabdruck unterscheidet zwei Zertifikate mit gleichem Namen und Ablaufdatum
        # (z. B. am selben Tag neu ausgestellt mit anderem Schlüsseltyp). Ältere Beschreibungen ohne
        # Fingerabdruck beginnen mit demselben Präfix und werden weiter als eigene erkannt.
        return f"{self.own_prefix(bundle)}{bundle.not_after:%Y-%m-%d} ({bundle.fingerprint_sha256[:8]})"

    @staticmethod
    def own_prefix(bundle: CertificateBundle) -> str:
        return f"{DESC_PREFIX}{common_name(bundle.certificate())} bis "

    @staticmethod
    def _services(cert: NasCert) -> str:
        return ", ".join(service_name(s) for s in cert.services) or "keine Dienste"

    # --- Verbindungstest ---

    def test_connection(self) -> Result:
        try:
            with self.connect(learn=True) as dsm:
                details = [f"Zertifikat der NAS: SHA-256 {dsm.served_fingerprint[:32]}… ({dsm.trust})",
                           f"angemeldet als: {self.config.username}"]
                certs = self.list_certs(dsm)
        except DsmError as exc:
            return Result(False, str(exc))
        details.append(f"{len(certs)} Zertifikat(e) auf der NAS:")
        for cert in certs:
            details.append(f"{cert.label}{' (Standard)' if cert.is_default else ''}: {self._services(cert)}")
        return Result(True, "Verbindung erfolgreich.", details)

    # --- Verteilung ---

    def plan(self, certs: list[NasCert], bundle: CertificateBundle, assignment: Assignment):
        """Bestimmt Ziel (falls schon vorhanden), Quellen und die umzuhängenden Dienste."""
        desc, prefix = self.import_desc(bundle), self.own_prefix(bundle)
        target = next((c for c in certs if c.desc == desc), None)
        own_older = [c for c in certs if c.desc.startswith(prefix) and c is not target]
        if assignment.source:
            configured = [c for c in certs if c.desc == assignment.source and c is not target]
            if not configured and not own_older and target is None:
                raise DsmError(f"Auf der NAS gibt es kein Zertifikat mit der Beschreibung „{assignment.source}“. "
                               f"Vorhanden: {', '.join(c.label for c in certs) or 'keine'}.")
        else:
            configured = [c for c in certs if c.is_default and c is not target and c not in own_older]
        wanted = parse_service_filter(assignment.services)
        moves = []  # (Dienst, Quelle)
        for cert in own_older:
            moves += [(s, cert) for s in cert.services]
        for cert in configured:
            moves += [(s, cert) for s in cert.services if matches(s, wanted)]
        return target, own_older, configured, moves

    def deploy(self, bundle: CertificateBundle, assignment: Assignment, dry_run: bool = False) -> DeployResult:
        steps: list[str] = []
        backup: dict = {}
        desc = self.import_desc(bundle)
        try:
            with self.connect() as dsm:
                certs = self.list_certs(dsm)
                target, own_older, configured, moves = self.plan(certs, bundle, assignment)
                for cert in configured:
                    steps.append(f"bisheriges Zertifikat {cert.label}{' (Standard)' if cert.is_default else ''}: "
                                 f"{self._services(cert)}")
                self._note_unknown_services(certs, assignment, steps)
                old_default = next((c for c in certs if c.is_default), None)

                if dry_run:
                    steps.append(f"Zertifikat ist schon vorhanden: {target.label}" if target else
                                 f"würde Zertifikat als „{desc}“ importieren"
                                 + (" (als Standardzertifikat)" if assignment.as_default else ""))
                    for service, source in moves:
                        steps.append(f"würde {service_name(service)} von {source.label} umhängen")
                    if not moves:
                        steps.append("keine Dienste zum Umhängen")
                    return DeployResult(True, "Trockenlauf erfolgreich: Anmeldung und Zugriff auf die NAS "
                                        "funktionieren.", steps)

                if target is None:
                    new_id = dsm.import_cert(bundle.key_pem, bundle.cert_pem, bundle.chain_pem, desc,
                                             assignment.as_default)
                    backup["imported"] = new_id
                    steps.append(f"Zertifikat als „{desc}“ importiert (ID {new_id})"
                                 + (", als Standardzertifikat" if assignment.as_default else ""))
                else:
                    new_id = target.id
                    steps.append(f"Zertifikat ist schon vorhanden: {target.label} (ID {new_id})")
                    if assignment.as_default and not target.is_default:
                        dsm.set_default(new_id, desc)
                        steps.append("als Standardzertifikat festgelegt")
                if assignment.as_default and old_default and old_default.id != new_id:
                    backup["old_default"] = {"id": old_default.id, "desc": old_default.desc}
                # Ab jetzt liefert die NAS dieses Zertifikat aus: für spätere Verbindungen merken.
                self.trust_fingerprint(bundle.fingerprint_sha256)

                if moves:
                    settings = [{"service": s, "old_id": source.id, "id": new_id} for s, source in moves]
                    backup["moves"] = [{"service": s, "from": source.id, "to": new_id} for s, source in moves]
                    answer = dsm.set_services(settings)
                    for service, source in moves:
                        steps.append(f"{service_name(service)}: {source.label} → „{desc}“")
                    if answer.get("restart_httpd"):
                        steps.append("DSM startet den Webserver neu")

                certs = self.list_certs(dsm)
                current = next((c for c in certs if c.id == new_id), None)
                if current is None:
                    raise DsmError(f"Das Zertifikat (ID {new_id}) ist nach dem Import nicht in der Liste der NAS.")
                if not current.services and not current.is_default:
                    raise DsmError("Das neue Zertifikat hat keinen Dienst und ist nicht das Standardzertifikat. "
                                   "Bei „Bisheriges Zertifikat“ und „Nur diese Dienste“ prüfen, was es "
                                   "übernehmen soll.")
                keep = {new_id} | {source.id for _, source in moves}
                self._remove_unused(dsm, certs, self.own_prefix(bundle), keep, steps)
        except DsmError as exc:
            return DeployResult(False, str(exc), steps, backup)
        return DeployResult(True, f"Zertifikat auf der NAS eingespielt, {len(moves)} Dienst(e) umgehängt.",
                            steps, backup)

    @staticmethod
    def _note_unknown_services(certs: list[NasCert], assignment: Assignment, steps: list[str]) -> None:
        wanted = parse_service_filter(assignment.services)
        if not wanted:
            return
        known = {name.casefold() for c in certs for s in c.services
                 for name in (service_name(s), str(s.get("service", "")))}
        unknown = [p.strip() for p in assignment.services.split(",") if p.strip() and p.strip().casefold() not in known]
        if unknown:
            names = sorted({service_name(s) for c in certs for s in c.services})
            steps.append(f"Hinweis: Dienst(e) {', '.join(unknown)} gibt es auf der NAS nicht. Vorhanden: "
                         f"{', '.join(names)}")

    @staticmethod
    def _remove_unused(dsm: DsmConnection, certs: list[NasCert], prefix: str, keep: set[str],
                       steps: list[str]) -> list[str]:
        """Löscht CertPilot-Zertifikate (mit diesem Präfix) ohne Dienste, die nicht Standard sind."""
        unused = [c for c in certs if c.desc.startswith(prefix) and not c.services and not c.is_default
                  and c.id not in keep]
        if unused:
            dsm.delete_certs([c.id for c in unused])
            for cert in unused:
                steps.append(f"altes Zertifikat {cert.label} (ID {cert.id}) gelöscht")
        return [c.desc for c in unused]

    # --- Prüfung ---

    def verify(self, bundle: CertificateBundle, assignment: Assignment) -> Result:
        details = []
        desc = self.import_desc(bundle)
        try:
            with self.connect() as dsm:
                certs = self.list_certs(dsm)
                target, _, _, remaining = self.plan(certs, bundle, assignment)
        except DsmError as exc:
            return Result(False, f"Prüfung fehlgeschlagen: {exc}")
        if target is None:
            return Result(False, f"Prüfung fehlgeschlagen: Das Zertifikat „{desc}“ ist nicht auf der NAS.")
        if remaining:
            service, source = remaining[0]
            return Result(False, f"Prüfung fehlgeschlagen: {service_name(service)} nutzt noch {source.label}.")
        if assignment.as_default and not target.is_default:
            return Result(False, f"Prüfung fehlgeschlagen: {target.label} ist nicht das Standardzertifikat.")
        details.append(f"{target.label}{' (Standard)' if target.is_default else ''}: {self._services(target)}")
        if not assignment.verify_tls:
            return Result(True, "Zuordnung auf der NAS geprüft (TLS-Prüfung ausgeschaltet).", details)
        # DSM lädt den Webserver nach dem Umhängen neu, das kann einige Sekunden dauern.
        tls = check_served_certificate(assignment.verify_host or self.config.host,
                                       assignment.verify_port or self.config.port, bundle.fingerprint_sha256,
                                       assignment.verify_servername or None, attempts=10, delay=3.0,
                                       protocol=assignment.verify_protocol)
        return Result(tls.ok, tls.message, details + tls.details)

    # --- Rücksprung ---

    def rollback(self, backup: dict, assignment: Assignment) -> Result:
        """Stellt so viel wie möglich wieder her; ein einzelner Fehler bricht nicht alles ab."""
        steps: list[str] = []
        errors: list[str] = []
        try:
            with self.connect() as dsm:
                certs = {c.id: c for c in self.list_certs(dsm)}
                back = []
                for move in backup.get("moves", []):
                    holder = certs.get(move.get("to"))
                    if move.get("from") not in certs:
                        errors.append(f"{service_name(move['service'])}: das alte Zertifikat gibt es nicht mehr")
                    elif holder and any(service_key(s) == service_key(move["service"]) for s in holder.services):
                        back.append(move)
                if back:
                    try:
                        dsm.set_services([{"service": m["service"], "old_id": m["to"], "id": m["from"]}
                                          for m in back])
                        for move in back:
                            steps.append(f"{service_name(move['service'])}: zurück auf "
                                         f"{certs[move['from']].label}")
                    except DsmError as exc:
                        errors.append(str(exc))
                old_default = backup.get("old_default")
                if old_default and old_default.get("id") in certs:
                    try:
                        dsm.set_default(old_default["id"], old_default.get("desc", ""))
                        steps.append(f"{certs[old_default['id']].label} wieder als Standardzertifikat festgelegt")
                    except DsmError as exc:
                        errors.append(f"Standardzertifikat nicht zurückgesetzt ({exc}). Bitte in DSM unter "
                                      f"Systemsteuerung → Sicherheit → Zertifikat von Hand festlegen.")
                imported = backup.get("imported")
                if imported:
                    current = next((c for c in self.list_certs(dsm) if c.id == imported), None)
                    if current and not current.services and not current.is_default:
                        try:
                            dsm.delete_certs([imported])
                            steps.append(f"neu importiertes Zertifikat {current.label} wieder gelöscht")
                        except DsmError as exc:
                            errors.append(str(exc))
                    elif current:
                        steps.append(f"neu importiertes Zertifikat {current.label} bleibt (noch in Benutzung)")
        except DsmError as exc:
            errors.append(str(exc))
        if errors:
            steps.extend(f"Fehler: {e}" for e in errors)
            return Result(False, f"Rücksprung unvollständig: {errors[0]}", steps)
        return Result(True, "Vorheriger Stand wiederhergestellt.", steps)

    # --- Aufräumen ---

    def cleanup(self, bundle: CertificateBundle | None, assignment: Assignment) -> Result:
        steps: list[str] = []
        prefix = self.own_prefix(bundle) if bundle else DESC_PREFIX
        try:
            with self.connect() as dsm:
                certs = self.list_certs(dsm)
                removed = self._remove_unused(dsm, certs, prefix, set(), steps)
                for cert in certs:
                    if cert.desc.startswith(prefix) and (cert.services or cert.is_default):
                        steps.append(f"{cert.label} bleibt, wird noch genutzt"
                                     f"{' (Standardzertifikat)' if cert.is_default else ''}: {self._services(cert)}")
        except DsmError as exc:
            return Result(False, f"Aufräumen fehlgeschlagen: {exc}", steps)
        if not removed:
            steps.append("keine ungenutzten CertPilot-Zertifikate auf der NAS")
        return Result(True, f"{len(removed)} ungenutzte(s) CertPilot-Zertifikat(e) auf der NAS gelöscht.", steps)
