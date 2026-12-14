"""Gemeinsame Grundlage für Zielmodule, die Dateien per SSH auf einen Linux-Server bringen.

Benutzt von: targets/linux_ssh (allgemein), targets/apache, targets/nginx.

Ablauf einer Verteilung (deploy):
  1. Dateien im gewählten Format erzeugen
  2. vorhandene Dateien auf dem Server lokal sichern (Arbeitsordner der Instanz)
  3. fehlenden Zielordner anlegen (Rechte 750, mit Gruppe, falls angegeben)
  4. neue Dateien atomar schreiben (Schlüssel: Rechte 600 bzw. 640 mit Gruppe)
  5. Befehle ausführen (z. B. Konfigurationstest, dann Dienst neu laden)
verify():   Dateien auf dem Server vergleichen und per TLS prüfen
rollback(): gesicherte Dateien zurückschreiben, neu angelegte Ordner entfernen,
            Befehle erneut ausführen
cleanup():  beim Löschen einer Zuweisung die eigenen Dateien und den leeren
            Zielordner entfernen

Unterklassen legen nur fest, welche Befehle laufen (commands) und welche
Prüfungen der Verbindungstest macht (connection_checks).
"""

import json
import posixpath
import re
import shlex
from datetime import datetime, timezone
from pathlib import Path

from certpilot.core import formats
from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import DeployResult, Result, TargetModule
from certpilot.modules.common.files import write_private
from certpilot.modules.common.ssh import RemoteError, RemoteHost, SshHost
from certpilot.modules.common.tls import PROTOCOL_CHOICES, PROTOCOL_HELP, Protocol, check_served_certificate
from certpilot.modules.fields import ModuleConfig, field

SAFE_PREFIX = re.compile(r"^[A-Za-z0-9._-]*$")
SAFE_GROUP = re.compile(r"^[a-z_][a-z0-9_-]*$")
# Rechte für Ordner, die CertPilot anlegt
DIR_MODE = 0o750


class SshConfig(ModuleConfig):
    host: str = field("Server", "DNS-Name oder IP-Adresse des Servers.", placeholder="webserver.example.org",
                      min_length=1)
    port: int = field("SSH-Port", default=22, ge=1, le=65535)
    username: str = field(
        "Benutzer", "Benutzer, als der sich CertPilot anmeldet. Empfohlen: ein eigener Benutzer "
        "„certpilot“ statt root. Das Einrichtungsskript auf der Seite des Ziels legt ihn an.",
        default="certpilot", min_length=1)
    use_sudo: bool = field(
        "Befehle mit sudo ausführen", "An: CertPilot stellt „sudo -n“ vor jeden Befehl, das Einrichtungsskript legt "
        "die passende sudo-Regel an. Aus, wenn es auf dem Server kein sudo gibt: Die Befehle laufen dann direkt, "
        "und CertPilot meldet sich als root an.", default=True)


class SshAssignment(ModuleConfig):
    format: str = field("Format", "In welcher Form die Dateien auf dem Server abgelegt werden.",
                        default="pem_fullchain", widget="format")
    directory: str = field(
        "Zielordner", "Absoluter Pfad auf dem Server. Fehlt der Ordner, legt CertPilot ihn beim Verteilen an; "
        "dafür muss der übergeordnete Ordner (z. B. /etc/ssl/certpilot) für den Benutzer beschreibbar sein.",
        placeholder="/etc/ssl/certpilot/example.org")
    file_prefix: str = field("Präfix für Dateinamen", "Optional, z. B. „example-org_“ ergibt "
                             "example-org_fullchain.pem.", default="")
    group: str = field(
        "Gruppe für Schlüsseldateien", "Optional. Dateien mit privatem Schlüssel bekommen diese Gruppe und "
        "Rechte 640 (sonst 600). Nötig, wenn der Dienst nicht als root liest.", default="")
    pfx_password: str = field("PFX-Passwort", "Nur für das Format PKCS#12/PFX.", default="", secret=True)
    pfx_legacy: bool = field("PFX: alte Verschlüsselung (3DES)", "Nur für ältere Systeme nötig.", default=False)
    verify_host: str = field(
        "Prüfen: Adresse", "Wo CertPilot nach dem Verteilen per TLS prüft, ob das neue Zertifikat "
        "ausgeliefert wird, z. B. www.example.org. Leer: nur die Dateien werden verglichen.", default="")
    verify_port: int = field("Prüfen: Port", "443 für HTTPS, 25 oder 587 für SMTP, 993 für IMAPS …", default=443,
                             ge=1, le=65535)
    verify_protocol: Protocol = field("Prüfen: Protokoll", PROTOCOL_HELP, default="auto", choices=PROTOCOL_CHOICES)
    verify_servername: str = field(
        "Prüfen: Servername (SNI)", "Nur nötig, wenn oben eine IP-Adresse steht oder der Server mehrere "
        "Seiten ausliefert: der Name, dessen Zertifikat geprüft werden soll.", default="")


def _contains_private_key(name: str, data: bytes) -> bool:
    return name.endswith((".pfx", ".p12")) or b"PRIVATE KEY" in data


class SshTargetBase(TargetModule):
    """Basisklasse; Unterklassen setzen Config, Assignment, name usw."""

    Config = SshConfig
    Assignment = SshAssignment
    supports_dry_run = True
    supports_rollback = True
    supports_cleanup = True
    uses_ssh = True
    # True: Die Befehle brauchen root. Ohne sudo muss sich CertPilot dann als root anmelden.
    needs_root = False

    def validate_config(self) -> list[str]:
        if self.needs_root and not self.config.use_sudo and self.config.username != "root":
            return ["Benutzer: Ohne sudo muss sich CertPilot als root anmelden (Benutzer „root“), sonst darf es "
                    "den Dienst nicht testen und neu laden."]
        return []

    # --- von Unterklassen anzupassen ---

    def commands(self, assignment: SshAssignment) -> list[tuple[str, str, bool]]:
        """Befehle nach dem Schreiben der Dateien, als (Beschreibung, Befehl, harmlos).

        Reihenfolge zählt; beim ersten Fehler wird abgebrochen. harmlos=True
        heißt: verändert nichts (z. B. Konfigurationstest) und läuft deshalb
        auch im Trockenlauf.
        """
        return []

    def connection_checks(self) -> list[tuple[str, str]]:
        """Harmlose Befehle für den Verbindungstest (verändern nichts), als (Beschreibung, Befehl)."""
        return []

    # --- Einrichtung auf dem Server ---

    def setup_script(self, public_key_line: str, assignments: list[SshAssignment]) -> str:
        """Skript, das alles Nötige auf dem Server einrichtet (siehe ssh_setup.py)."""
        from certpilot.modules.common import ssh_setup

        lines = [command for _label, command, _harmless in self.commands(self.Assignment(directory="/"))]
        lines += [label_cmd[1] for a in assignments for label_cmd in self.commands(a)]
        lines += [command for _label, command in self.connection_checks()]
        usable, manual = ssh_setup.sudo_commands(lines)
        plain = sorted({c for c in lines if c and not c.startswith("sudo ")})
        return ssh_setup.build_script(
            username=self.config.username, public_key_line=public_key_line,
            directories=sorted({a.directory for a in assignments}),
            groups=sorted({a.group for a in assignments if a.group}),
            commands=usable, manual_commands=manual, name=self.id or "ziel", plain_commands=plain)

    # --- Verbindung ---

    def connect(self, learn_host_key: bool = False) -> RemoteHost:
        if self.context.ssh_private_key is None:
            raise RemoteError("Kein SSH-Schlüssel verfügbar.")
        return SshHost(self.config.host, self.config.port, self.config.username, self.context.ssh_private_key(),
                       self.context.work_dir / "known_hosts", learn_host_key=learn_host_key)

    # --- Prüfungen ---

    def validate_assignment(self, assignment: SshAssignment) -> list[str]:
        errors = []
        try:
            formats.get_format(assignment.format)
        except KeyError:
            errors.append(f"Format: unbekannt ({assignment.format})")
        if assignment.format == "pkcs12" and not assignment.pfx_password:
            errors.append("PFX-Passwort: für PKCS#12 erforderlich.")
        d = assignment.directory
        if not d.startswith("/") or "/../" in d + "/" or any(c in d for c in "\n\r\0"):
            errors.append("Zielordner: bitte einen absoluten Pfad angeben, z. B. /etc/ssl/certpilot/example.org")
        if not SAFE_PREFIX.match(assignment.file_prefix):
            errors.append("Präfix: nur Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich.")
        if assignment.group and not SAFE_GROUP.match(assignment.group):
            errors.append("Gruppe: ungültiger Gruppenname.")
        return errors

    def test_connection(self) -> Result:
        try:
            with self.connect(learn_host_key=True) as remote:
                code, user = remote.run("id -un")
                details = [f"Server-Schlüssel: {remote.host_key_fingerprint}"
                           + (" (neu gespeichert – bitte mit der Ausgabe des Einrichtungsskripts vergleichen)"
                              if remote.new_host_key else " (bekannt)"),
                           f"angemeldet als: {user}"]
                ok = code == 0
                for label, command in self.connection_checks():
                    code, out = remote.run(command)
                    details.append(f"{label}: {'OK' if code == 0 else 'FEHLER'} ({command})"
                                   + (f" – {out.splitlines()[-1]}" if out and code != 0 else ""))
                    ok = ok and code == 0
                    if code != 0 and user != "root" and not command.startswith("sudo "):
                        details.append(f"Hinweis: Der Befehl läuft ohne sudo als {user}. Für Apache oder nginx "
                                       "braucht er root-Rechte: „Befehle mit sudo ausführen“ einschalten oder als "
                                       "root anmelden, danach das Einrichtungsskript erneut ausführen.")
        except RemoteError as exc:
            return Result(False, str(exc))
        return Result(ok, "Verbindung erfolgreich." if ok else "Verbindung steht, aber eine Prüfung schlug fehl.",
                      details)

    # --- Verteilung ---

    def files(self, bundle: CertificateBundle, assignment: SshAssignment) -> dict[str, bytes]:
        """Zielpfad auf dem Server -> Inhalt."""
        options = {"password": assignment.pfx_password, "legacy": assignment.pfx_legacy}
        rendered = formats.render(assignment.format, bundle, options)
        return {posixpath.join(assignment.directory, assignment.file_prefix + name): data
                for name, data in rendered.items()}

    def _mode(self, path: str, data: bytes, assignment: SshAssignment) -> tuple[int, str]:
        if _contains_private_key(path, data):
            return (0o640, assignment.group) if assignment.group else (0o600, "")
        return 0o644, ""

    def _run_commands(self, remote: RemoteHost, assignment: SshAssignment, steps: list[str],
                      backup: dict | None = None) -> str | None:
        """Führt die Befehle aus. Gibt bei einem Fehler die Meldung zurück, sonst None.

        Vor dem ersten verändernden Befehl (z. B. Neuladen) wird in backup
        vermerkt, dass der Dienst angefasst wurde – nur dann muss rollback()
        ihn erneut laden.
        """
        for label, command, harmless in self.commands(assignment):
            if not harmless and backup is not None:
                backup["reloaded"] = True
            code, out = remote.run(command)
            if code != 0:
                steps.append(f"{label} fehlgeschlagen: {command}")
                if out:
                    steps.extend(out.splitlines()[-10:])
                return f"{label} fehlgeschlagen (Rückgabewert {code})."
            steps.append(f"{label}: OK ({command})")
        return None

    def deploy(self, bundle: CertificateBundle, assignment: SshAssignment, dry_run: bool = False) -> DeployResult:
        try:
            files = self.files(bundle, assignment)
        except ValueError as exc:
            return DeployResult(False, f"Format konnte nicht erzeugt werden: {exc}")
        steps: list[str] = []
        try:
            with self.connect() as remote:
                if dry_run:
                    return self._dry_run(remote, files, assignment, steps)
                backup = self._backup(remote, files)
                steps.append(f"Sicherung: {len(backup['saved'])} vorhandene Datei(en)")
                try:
                    for directory in self._missing_dirs(remote, assignment.directory):
                        remote.make_dir(directory, DIR_MODE, assignment.group)
                        backup["created_dirs"].append(directory)
                        steps.append(f"Ordner angelegt: {directory} ({DIR_MODE:o})")
                    for path, data in files.items():
                        mode, group = self._mode(path, data, assignment)
                        remote.write_file(path, data, mode, group)
                        steps.append(f"geschrieben: {path} ({mode:o})")
                except RemoteError as exc:
                    steps.append(str(exc))
                    return DeployResult(False, str(exc), steps, backup=backup)
                try:
                    error = self._run_commands(remote, assignment, steps, backup)
                except RemoteError as exc:
                    # z. B. Verbindung beim Neuladen abgebrochen: Dateien sind schon geschrieben,
                    # also die Sicherung mitgeben, damit der Rücksprung es versucht.
                    steps.append(str(exc))
                    return DeployResult(False, str(exc), steps, backup=backup)
                if error:
                    return DeployResult(False, error, steps, backup=backup)
        except RemoteError as exc:
            steps.append(str(exc))
            return DeployResult(False, str(exc), steps)
        return DeployResult(True, f"{len(files)} Datei(en) auf {self.config.host} geschrieben.", steps, backup=backup)

    def _missing_dirs(self, remote: RemoteHost, directory: str) -> list[str]:
        """Fehlende Ordner bis zum Zielordner, von oben nach unten."""
        missing = []
        path = directory.rstrip("/") or "/"
        while path != "/" and not remote.dir_exists(path):
            missing.append(path)
            path = posixpath.dirname(path)
        return list(reversed(missing))

    def _dry_run(self, remote, files, assignment, steps) -> DeployResult:
        directory = assignment.directory
        missing = self._missing_dirs(remote, directory)
        if missing:
            parent = posixpath.dirname(missing[0])
            code, _out = remote.run(f"test -w {_q(parent)}")
            if code != 0:
                return DeployResult(False, f"Trockenlauf: Ordner {directory} fehlt, und in {parent} darf "
                                    f"{self.config.username} keine Ordner anlegen.", steps)
            steps.extend(f"würde Ordner anlegen: {d}" for d in missing)
        else:
            code, _out = remote.run(f"test -w {_q(directory)}")
            if code != 0:
                return DeployResult(False, f"Trockenlauf: Ordner {directory} ist nicht beschreibbar.", steps)
            steps.append(f"Ordner {directory} ist beschreibbar")
        steps.extend(f"würde schreiben: {p}" for p in files)
        # Nur Befehle, die nichts verändern, werden im Trockenlauf wirklich ausgeführt.
        for label, command, harmless in self.commands(assignment):
            if harmless:
                code, out = remote.run(command)
                if code != 0:
                    steps.append(f"{label} fehlgeschlagen: {command}")
                    steps.extend(out.splitlines()[-10:])
                    return DeployResult(False, f"Trockenlauf: {label} fehlgeschlagen.", steps)
                steps.append(f"{label}: OK ({command})")
            else:
                steps.append(f"würde ausführen: {command}")
        return DeployResult(True, "Trockenlauf erfolgreich, nichts verändert.", steps)

    def _backup(self, remote: RemoteHost, files: dict[str, bytes]) -> dict:
        """Sichert vorhandene Dateien lokal. Rückgabe: Angaben für rollback()."""
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        folder = self.context.work_dir / "sicherungen" / stamp
        saved, missing = {}, []
        for index, path in enumerate(files):
            existing = remote.read_file(path)
            if existing is None:
                missing.append(path)
                continue
            data, mode = existing
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            local = folder / f"{index}.bin"
            write_private(local, data)
            saved[path] = {"local": str(local), "mode": mode}
        if saved:
            write_private(folder / "inhalt.json", json.dumps(saved, indent=2).encode())
        return {"saved": saved, "missing": missing, "reloaded": False, "created_dirs": []}

    def rollback(self, backup: dict, assignment: SshAssignment) -> Result:
        steps: list[str] = []
        try:
            with self.connect() as remote:
                for path, info in backup.get("saved", {}).items():
                    data = Path(info["local"]).read_bytes()
                    remote.write_file(path, data, info["mode"], assignment.group if info["mode"] == 0o640 else "")
                    steps.append(f"wiederhergestellt: {path}")
                for path in backup.get("missing", []):
                    remote.remove(path)
                    steps.append(f"entfernt (gab es vorher nicht): {path}")
                for directory in reversed(backup.get("created_dirs", [])):
                    if remote.list_dir(directory) == []:
                        remote.remove_dir(directory)
                        steps.append(f"Ordner entfernt (gab es vorher nicht): {directory}")
                if backup.get("reloaded"):
                    error = self._run_commands(remote, assignment, steps)
                else:
                    error = None
                    steps.append("Dienst wurde noch nicht neu geladen – kein erneutes Laden nötig")
        except (RemoteError, OSError) as exc:
            return Result(False, f"Rücksprung fehlgeschlagen: {exc}", steps)
        if error:
            return Result(False, f"Dateien wiederhergestellt, aber: {error}", steps)
        return Result(True, "Vorheriger Stand wiederhergestellt.", steps)

    def verify(self, bundle: CertificateBundle, assignment: SshAssignment) -> Result:
        try:
            files = self.files(bundle, assignment)
            options = {"password": assignment.pfx_password, "legacy": assignment.pfx_legacy}
            with self.connect() as remote:
                for path, data in files.items():
                    current = remote.read_file(path)
                    # Inhalt vergleichen, nicht Bytes: Eine PFX-Datei sieht bei jedem Erzeugen anders aus.
                    if current is None or not formats.same_content(assignment.format, data, current[0], options):
                        return Result(False, f"{path} auf dem Server entspricht nicht dem verteilten Stand.")
        except (RemoteError, ValueError) as exc:
            return Result(False, f"Prüfung fehlgeschlagen: {exc}")
        details = [f"{len(files)} Datei(en) auf dem Server stimmen überein"]
        if not assignment.verify_host:
            return Result(True, "Dateien geprüft (keine TLS-Prüfung eingerichtet).", details)
        tls = check_served_certificate(assignment.verify_host, assignment.verify_port, bundle.fingerprint_sha256,
                                       assignment.verify_servername or None, protocol=assignment.verify_protocol)
        return Result(tls.ok, tls.message, details + tls.details)


    def cleanup(self, bundle: CertificateBundle | None, assignment: SshAssignment) -> Result:
        directory = assignment.directory.rstrip("/") or "/"
        try:
            own = [posixpath.basename(p) for p in self.files(bundle, assignment)] if bundle else []
        except ValueError:
            own = []
        steps: list[str] = []
        try:
            with self.connect() as remote:
                content = remote.list_dir(directory)
                if content is None:
                    return Result(True, f"Ordner {directory} gibt es auf {self.config.host} nicht (mehr).")
                # Eigene Dateien und liegen gebliebene temporäre Dateien einer abgebrochenen Verteilung
                for name in content:
                    if name in own or (name.startswith(".") and name.endswith(".certpilot-neu")):
                        path = posixpath.join(directory, name)
                        remote.remove(path)
                        steps.append(f"entfernt: {path}")
                rest = remote.list_dir(directory) or []
                if rest:
                    steps.extend(f"bleibt (nicht von CertPilot): {posixpath.join(directory, n)}" for n in rest)
                    return Result(True, f"Dateien entfernt. Ordner {directory} enthält noch andere Dateien und "
                                  "bleibt bestehen.", steps)
                remote.remove_dir(directory)
                steps.append(f"Ordner entfernt: {directory}")
        except RemoteError as exc:
            steps.append(str(exc))
            return Result(False, f"Dateien konnten nicht entfernt werden: {exc}", steps)
        return Result(True, f"Dateien und Ordner {directory} auf {self.config.host} entfernt.", steps)


def _q(value: str) -> str:
    return shlex.quote(value)


_SUDO_PREFIX = re.compile(r"^sudo\s+(?:-n\s+)?")
_PARTS = re.compile(r"(\s*(?:&&|\|\||;)\s*)")
_COMPLEX = re.compile(r"[{}()'\"`$\\]")


def sudo(use_sudo: bool, command: str) -> str:
    """Stellt „sudo -n“ vor jeden Teil des Befehls (-n: nie nach einem Passwort fragen, sofort scheitern).

    Ohne sudo wird ein schon eingetragenes „sudo“ entfernt. So gilt immer der Haken
    „Befehle mit sudo ausführen“, egal ob jemand „sudo -n“ von Hand eingetragen hat.
    Teile: „a && b“, „a; b“, „a || b“. Befehle mit Klammern, Anführungszeichen oder
    Variablen bleiben unverändert (sudo dann selbst eintragen).
    """
    command = command.strip()
    if _COMPLEX.search(command):
        # Klammern, Anführungszeichen, Variablen: nicht zerlegbar, bleibt wie eingetragen.
        return command
    pieces = _PARTS.split(command)
    result = []
    for index, piece in enumerate(pieces):
        if index % 2:  # Trennzeichen
            result.append(piece)
            continue
        plain = _SUDO_PREFIX.sub("", piece)
        result.append(f"sudo -n {plain}" if use_sudo and plain else plain)
    return "".join(result)
