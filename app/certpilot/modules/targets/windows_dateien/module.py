"""Zielmodul „Windows-Server (Dateien)“: Zertifikatsdatei per PowerShell-Remoting in einen Ordner schreiben.

Für Windows-Dienste, die ihr Zertifikat aus einer Datei lesen (Tomcat-Keystore
als PFX, Java-Anwendungen, eigene Software …). Danach startet CertPilot auf
Wunsch einen Windows-Dienst neu. Verbindung wie beim Exchange-Modul: vorhandener
WinRM-Dienst (Port 5985), nur Kerberos, jede Nachricht verschlüsselt (siehe
modules/common/winrm.py). Auf dem Server wird nichts installiert.

Ablauf einer Verteilung (deploy):
  1. Dateien im gewählten Format erzeugen, Dateiname wie in der Zuweisung festgelegt
  2. vorhandene Dateien lesen und lokal sichern (Arbeitsordner der Instanz)
  3. fehlenden Zielordner anlegen
  4. Dateien schreiben (erst daneben, dann die alte ersetzen; Rechte der alten Datei bleiben)
  5. Dienst neu starten und warten, bis er wieder läuft
verify():   Dateien zurücklesen und vergleichen, auf Wunsch per TLS prüfen
rollback(): gesicherte Dateien zurückschreiben, neue entfernen, Dienst erneut starten
cleanup():  beim Löschen einer Zuweisung die eigenen Dateien entfernen

Doku: docs/module/windows-dateien.md
"""

import json
import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

from certpilot.core import formats
from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import DeployResult, Result, TargetModule
from certpilot.modules.common.files import write_private
from certpilot.modules.common.tls import (
    PROTOCOL_CHOICES,
    PROTOCOL_HELP,
    Protocol,
    check_served_certificate,
)
from certpilot.modules.common.winrm import WinRm, WinRmError
from certpilot.modules.fields import ModuleConfig, field
from certpilot.modules.targets.windows_dateien.api import WindowsFiles

# Laufwerk, Doppelpunkt, Backslash, danach Ordnernamen ohne die unter Windows verbotenen Zeichen.
WINDOWS_DIR = re.compile(r'^[A-Za-z]:\\(?:[^<>:"/\\|?*\x00-\x1f]+\\?)*$')
FORBIDDEN_IN_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
RESERVED_NAMES = {"con", "prn", "aux", "nul", *(f"com{i}" for i in range(1, 10)), *(f"lpt{i}" for i in range(1, 10))}
# Dienstname: keine Platzhalter (*, ?, [), sonst träfe Restart-Service mehrere Dienste.
SERVICE_NAME = re.compile(r"^[A-Za-z0-9 ._()$#@+-]{1,256}$")
# Nach einem Neustart braucht z. B. Tomcat eine Weile, bis er TLS ausliefert.
TLS_ATTEMPTS_AFTER_RESTART = 24
TLS_DELAY_AFTER_RESTART = 5.0


class Config(ModuleConfig):
    host: str = field(
        "Server (FQDN)", "Vollständiger Name des Windows-Servers im Active Directory. Kerberos braucht den "
        "Namen, keine IP-Adresse.", placeholder="app.ad.example.org", min_length=1)
    address: str = field(
        "Verbindungsadresse (optional)", "Nur wenn der Name vom CertPilot-Host aus nicht auflösbar ist: IP-Adresse "
        "für die Verbindung. Kerberos nutzt trotzdem den Namen oben.", default="", placeholder="192.0.2.30")
    port: int = field("WinRM-Port", "Standard 5985 (HTTP, Nachrichten per Kerberos verschlüsselt).",
                      default=5985, ge=1, le=65535)
    realm: str = field(
        "Kerberos-Realm", "AD-Domäne in Großbuchstaben. Leer: aus dem Servernamen abgeleitet.", default="",
        placeholder="AD.EXAMPLE.ORG")
    kdc: str = field(
        "Domänencontroller (optional)", "Kommagetrennt. Leer: werden per DNS gesucht (SRV-Einträge der Domäne).",
        default="", placeholder="dc1.ad.example.org, dc2.ad.example.org")
    username: str = field("Benutzer", "Domänenbenutzer, der auf dem Server lokaler Administrator ist "
                          "(siehe Doku-Seite).", default="certpilot", min_length=1)
    password: str = field("Passwort", secret=True, min_length=1)


class Assignment(ModuleConfig):
    format: str = field("Format", "In welcher Form die Datei abgelegt wird. Für Tomcat und andere Java-Dienste "
                        "meist PKCS#12/PFX.", default="pkcs12", widget="format")
    directory: str = field(
        "Zielordner", "Absoluter Pfad auf dem Server. Fehlt der Ordner, legt CertPilot ihn an.",
        placeholder=r"C:\Program Files\Apache Software Foundation\Tomcat 9.0\conf", min_length=1)
    file_name: str = field(
        "Dateiname", "Optional. Bei Formaten mit einer Datei (PFX, DER, PEM alles in einer Datei) der genaue "
        "Dateiname, z. B. „wildcard_example-org.pfx“ oder „zertifikat.cer“. Bei Formaten mit mehreren Dateien "
        "wird er vorangestellt, z. B. „tomcat_“ ergibt tomcat_fullchain.pem. Leer: Name des Formats "
        "(z. B. certificate.pfx).", default="")
    pfx_password: str = field("PFX-Passwort", "Nur für das Format PKCS#12/PFX, z. B. das Passwort aus der "
                              "Tomcat-Konfiguration (certificateKeystorePassword).", default="", secret=True)
    pfx_legacy: bool = field("PFX: alte Verschlüsselung (3DES)", "Nur für ältere Systeme nötig (z. B. Java 8 "
                             "vor Update 301).", default=False)
    service: str = field(
        "Dienst danach neu starten", "Optional. Name des Windows-Dienstes (wie in services.msc unter "
        "„Dienstname“, z. B. Tomcat9) oder sein Anzeigename. Nicht im Trockenlauf.", default="",
        placeholder="Tomcat9")
    verify_host: str = field(
        "Prüfen: Adresse", "Wo CertPilot nach dem Verteilen per TLS prüft, ob das neue Zertifikat ausgeliefert "
        "wird, z. B. app.example.org. Leer: nur die Dateien werden verglichen.", default="")
    verify_port: int = field("Prüfen: Port", "z. B. 443 oder 8443 bei Tomcat.", default=443, ge=1, le=65535)
    verify_protocol: Protocol = field("Prüfen: Protokoll", PROTOCOL_HELP, default="auto", choices=PROTOCOL_CHOICES)
    verify_servername: str = field(
        "Prüfen: Servername (SNI)", "Nur nötig, wenn oben eine IP-Adresse steht: der Name, dessen Zertifikat "
        "geprüft werden soll.", default="")


def windows_join(directory: str, name: str) -> str:
    return directory.rstrip("\\") + "\\" + name


class Module(TargetModule):
    name = "Windows-Server (Dateien)"
    description = ("Schreibt die Zertifikatsdatei per PowerShell-Remoting (WinRM, nur Kerberos, verschlüsselt) in "
                   "einen Ordner auf einem Windows-Server, z. B. als PFX für Tomcat, und startet danach einen "
                   "Windows-Dienst neu.")
    version = "1.0"
    docs = "module/windows-dateien.md"
    Config = Config
    Assignment = Assignment
    supports_dry_run = True
    supports_rollback = True
    supports_cleanup = True

    # --- Verbindung ---

    def winrm(self) -> WinRm:
        c = self.config
        # Ein Dienstneustart mit Warten kann länger dauern als die üblichen 120 Sekunden.
        return WinRm(c.host, c.username, c.password, port=c.port, realm=c.realm, kdc=c.kdc, address=c.address,
                     timeout=240)

    @contextmanager
    def connect(self) -> Iterator[WindowsFiles]:
        with self.winrm().session() as session:
            yield WindowsFiles(session)

    # --- Prüfungen ---

    def validate_config(self) -> list[str]:
        return self.winrm().problems()

    def validate_assignment(self, assignment: Assignment) -> list[str]:
        errors = []
        try:
            formats.get_format(assignment.format)
        except KeyError:
            errors.append(f"Format: unbekannt ({assignment.format})")
        if assignment.format == "pkcs12" and not assignment.pfx_password:
            errors.append("PFX-Passwort: für PKCS#12 erforderlich.")
        d = assignment.directory
        parts = d.rstrip("\\").split("\\")[1:]
        if not WINDOWS_DIR.match(d) or any(p in (".", "..") or p != p.rstrip(" .") for p in parts if p):
            errors.append(r"Zielordner: bitte einen absoluten Windows-Pfad angeben, z. B. C:\Programme\Dienst\conf")
        name = assignment.file_name
        if name and (FORBIDDEN_IN_NAME.search(name) or name != name.strip() or name.endswith(".")
                     or name.split(".")[0].lower() in RESERVED_NAMES):
            errors.append('Dateiname: keine der Zeichen \\ / : * ? " < > |, kein Leerzeichen oder Punkt am Ende.')
        if assignment.service and not SERVICE_NAME.match(assignment.service):
            errors.append("Dienst: bitte den genauen Dienstnamen angeben, ohne Platzhalter wie * oder ?.")
        return errors

    def test_connection(self) -> Result:
        try:
            with self.connect() as api:
                info = api.info()
        except WinRmError as exc:
            return Result(False, str(exc))
        details = [f"Server: {info.get('computer')}", f"angemeldet als: {info.get('user')}",
                   f"PowerShell {info.get('version')}"]
        if not info.get("admin"):
            details.append("Achtung: Der Benutzer ist auf dem Server kein Administrator. Ordner wie "
                           r"C:\Program Files sind dann nicht beschreibbar, und Dienste lassen sich nicht neu starten.")
        return Result(True, "Verbindung erfolgreich.", details)

    # --- Dateien ---

    def files(self, bundle: CertificateBundle, assignment: Assignment) -> dict[str, bytes]:
        """Zielpfad auf dem Server -> Inhalt."""
        options = {"password": assignment.pfx_password, "legacy": assignment.pfx_legacy}
        rendered = formats.render(assignment.format, bundle, options)
        name = assignment.file_name
        if len(rendered) == 1 and name:
            return {windows_join(assignment.directory, name): next(iter(rendered.values()))}
        return {windows_join(assignment.directory, name + file): data for file, data in rendered.items()}

    # --- Verteilung ---

    def deploy(self, bundle: CertificateBundle, assignment: Assignment, dry_run: bool = False) -> DeployResult:
        try:
            files = self.files(bundle, assignment)
        except ValueError as exc:
            return DeployResult(False, f"Format konnte nicht erzeugt werden: {exc}")
        steps: list[str] = []
        backup: dict | None = None
        try:
            with self.connect() as api:
                if dry_run:
                    return self._dry_run(api, files, assignment, steps)
                backup = self._backup(api, files)
                steps.append(f"Sicherung: {len(backup['saved'])} vorhandene Datei(en)")
                for directory in api.make_dirs(assignment.directory):
                    backup["created_dirs"].append(directory)
                    steps.append(f"Ordner angelegt: {directory}")
                for path in api.write(files):
                    steps.append(f"geschrieben: {path}")
                if assignment.service:
                    backup["restarted"] = True
                    state = api.restart(assignment.service)
                    steps.append(f"Dienst neu gestartet: {state.get('display') or state.get('name')} "
                                 f"({state.get('name')}), Status {state.get('status')}")
        except WinRmError as exc:
            steps.append(str(exc))
            # Ist schon etwas geschrieben, die Sicherung mitgeben, damit der Rücksprung es versucht.
            return DeployResult(False, str(exc), steps, backup=backup or {})
        message = f"{len(files)} Datei(en) auf {self.config.host} geschrieben"
        message += f", Dienst {assignment.service} neu gestartet." if assignment.service else "."
        return DeployResult(True, message, steps, backup=backup)

    def _dry_run(self, api: WindowsFiles, files: dict[str, bytes], assignment: Assignment,
                 steps: list[str]) -> DeployResult:
        probe = api.probe(assignment.directory)
        if not probe.get("writable"):
            where = probe.get("existing") or assignment.directory
            return DeployResult(False, f"Trockenlauf: In {where} darf {self.config.username} nicht schreiben "
                                f"({probe.get('error') or 'kein Schreibrecht'}).", steps)
        steps.extend(f"würde Ordner anlegen: {d}" for d in probe["missing"])
        if not probe["missing"]:
            steps.append(f"Ordner {assignment.directory} ist beschreibbar")
        existing = api.read(list(files)) if not probe["missing"] else {}
        for path in files:
            steps.append(f"würde ersetzen: {path}" if existing.get(path) is not None else f"würde schreiben: {path}")
        if assignment.service:
            state = api.service(assignment.service)
            steps.append(f"würde Dienst neu starten: {state.get('display')} ({state.get('name')}), "
                         f"jetzt {state.get('status')}")
        return DeployResult(True, "Trockenlauf erfolgreich, nichts verändert.", steps)

    def _backup(self, api: WindowsFiles, files: dict[str, bytes]) -> dict:
        """Liest vorhandene Dateien und sichert sie lokal. Rückgabe: Angaben für rollback()."""
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        folder = self.context.work_dir / "sicherungen" / stamp
        saved, missing = {}, []
        for index, (path, data) in enumerate(api.read(list(files)).items()):
            if data is None:
                missing.append(path)
                continue
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            local = folder / f"{index}.bin"
            write_private(local, data)
            saved[path] = {"local": str(local)}
        if saved:
            write_private(folder / "inhalt.json", json.dumps(saved, indent=2).encode())
        return {"saved": saved, "missing": missing, "created_dirs": [], "restarted": False}

    def rollback(self, backup: dict, assignment: Assignment) -> Result:
        steps: list[str] = []
        try:
            restore = {path: Path(info["local"]).read_bytes() for path, info in backup.get("saved", {}).items()}
            with self.connect() as api:
                if restore:
                    steps.extend(f"wiederhergestellt: {p}" for p in api.write(restore))
                if backup.get("missing"):
                    steps.extend(f"entfernt (gab es vorher nicht): {p}" for p in api.remove_files(backup["missing"]))
                if backup.get("created_dirs"):
                    removed = api.remove_empty_dirs(list(reversed(backup["created_dirs"])))
                    steps.extend(f"Ordner entfernt (gab es vorher nicht): {d}" for d in removed)
                if backup.get("restarted") and assignment.service:
                    state = api.restart(assignment.service)
                    steps.append(f"Dienst erneut gestartet: {state.get('name')}, Status {state.get('status')}")
        except (WinRmError, OSError) as exc:
            return Result(False, f"Rücksprung fehlgeschlagen: {exc}", steps)
        return Result(True, "Vorheriger Stand wiederhergestellt.", steps)

    def verify(self, bundle: CertificateBundle, assignment: Assignment) -> Result:
        options = {"password": assignment.pfx_password, "legacy": assignment.pfx_legacy}
        try:
            files = self.files(bundle, assignment)
            with self.connect() as api:
                current = api.read(list(files))
        except (WinRmError, ValueError) as exc:
            return Result(False, f"Prüfung fehlgeschlagen: {exc}")
        for path, data in files.items():
            found = current.get(path)
            # Inhalt vergleichen, nicht Bytes: Eine PFX-Datei sieht bei jedem Erzeugen anders aus.
            if found is None or not formats.same_content(assignment.format, data, found, options):
                return Result(False, f"{path} auf dem Server entspricht nicht dem verteilten Stand.")
        details = [f"{len(files)} Datei(en) auf dem Server stimmen überein"]
        if not assignment.verify_host:
            return Result(True, "Dateien geprüft (keine TLS-Prüfung eingerichtet).", details)
        wait = {"attempts": TLS_ATTEMPTS_AFTER_RESTART, "delay": TLS_DELAY_AFTER_RESTART} if assignment.service else {}
        tls = check_served_certificate(assignment.verify_host, assignment.verify_port, bundle.fingerprint_sha256,
                                       assignment.verify_servername or None, protocol=assignment.verify_protocol,
                                       **wait)
        return Result(tls.ok, tls.message, details + tls.details)

    def cleanup(self, bundle: CertificateBundle | None, assignment: Assignment) -> Result:
        if bundle is None:
            return Result(True, "Kein Zertifikat bekannt, auf dem Server bleibt alles, wie es ist.")
        try:
            paths = list(self.files(bundle, assignment))
            with self.connect() as api:
                removed = api.remove_files(paths)
        except (WinRmError, ValueError) as exc:
            return Result(False, f"Dateien konnten nicht entfernt werden: {exc}")
        if not removed:
            return Result(True, "Keine Dateien von CertPilot mehr auf dem Server.")
        note = "Der Dienst wurde nicht neu gestartet; er liest die Datei spätestens beim nächsten Start nicht mehr."
        return Result(True, f"{len(removed)} Datei(en) auf {self.config.host} entfernt.", [*removed, note])
