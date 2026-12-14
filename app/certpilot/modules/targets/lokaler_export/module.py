"""Zielmodul "Lokaler Export": schreibt Zertifikatsdateien in einen Ordner
auf dem Docker-Host, im gewünschten Format.

Ablage: /home/certpilot/data/export/<Ordner>/ (im Container /data/export/…).
Nützlich für Werkzeuge, die Zertifikate selbst abholen, und als einfaches
Beispiel für ein vollständiges Zielmodul.

Doku: docs/module/lokaler-export.md
"""

import re
from pathlib import Path

from certpilot.core import formats
from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import DeployResult, Result, TargetModule
from certpilot.modules.common.files import backup_files, restore_files, write_private
from certpilot.modules.fields import ModuleConfig, field

SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def export_root() -> Path:
    from certpilot.settings import get_settings

    return get_settings().data_dir / "export"


class Config(ModuleConfig):
    folder: str = field(
        "Ordner",
        "Unterordner von /home/certpilot/data/export/, z. B. „haproxy“.",
        placeholder="mein-dienst",
    )


class Assignment(ModuleConfig):
    format: str = field("Format", "In welcher Form die Dateien geschrieben werden.", widget="format")
    file_prefix: str = field(
        "Präfix für Dateinamen",
        "Optional, z. B. „example-org_“ ergibt example-org_fullchain.pem.",
        default="",
    )
    pfx_password: str = field("PFX-Passwort", "Nur für das Format PKCS#12/PFX.", default="", secret=True)
    pfx_legacy: bool = field("PFX: alte Verschlüsselung (3DES)", "Nur für ältere Systeme nötig.", default=False)


class Module(TargetModule):
    name = "Lokaler Export"
    description = "Schreibt die Zertifikatsdateien in einen Ordner auf dem Docker-Host (unter data/export)."
    version = "1.0"
    docs = "module/lokaler-export.md"
    Config = Config
    Assignment = Assignment
    supports_dry_run = True
    supports_rollback = True
    supports_cleanup = True

    def _dir(self) -> Path:
        return export_root() / self.config.folder

    def validate_config(self) -> list[str]:
        if not SAFE_NAME.match(self.config.folder):
            return ["Ordner: nur Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich, keine Unterordner."]
        return []

    def validate_assignment(self, assignment: Assignment) -> list[str]:
        errors = []
        try:
            formats.get_format(assignment.format)
        except KeyError:
            errors.append(f"Format: unbekannt ({assignment.format})")
        if assignment.format == "pkcs12" and not assignment.pfx_password:
            errors.append("PFX-Passwort: für PKCS#12 erforderlich.")
        if assignment.file_prefix and not SAFE_NAME.match(assignment.file_prefix):
            errors.append("Präfix: nur Buchstaben, Ziffern, Punkt, Bindestrich und Unterstrich.")
        return errors

    def test_connection(self) -> Result:
        folder = self._dir()
        try:
            folder.mkdir(parents=True, exist_ok=True, mode=0o700)
            probe = folder / ".certpilot-schreibtest"
            write_private(probe, b"ok")
            probe.unlink()
        except OSError as exc:
            return Result(False, f"Ordner {folder} ist nicht beschreibbar: {exc}")
        return Result(True, f"Ordner {folder} ist beschreibbar.")

    def _files(self, bundle: CertificateBundle, assignment: Assignment) -> dict[Path, bytes]:
        options = {"password": assignment.pfx_password, "legacy": assignment.pfx_legacy}
        rendered = formats.render(assignment.format, bundle, options)
        return {self._dir() / f"{assignment.file_prefix}{name}": data for name, data in rendered.items()}

    def deploy(self, bundle: CertificateBundle, assignment: Assignment, dry_run: bool = False) -> DeployResult:
        try:
            files = self._files(bundle, assignment)
        except ValueError as exc:
            return DeployResult(False, f"Format konnte nicht erzeugt werden: {exc}")
        names = [str(p) for p in files]
        if dry_run:
            check = self.test_connection()
            return DeployResult(check.ok, "Trockenlauf: " + check.message, [f"würde schreiben: {n}" for n in names])

        backup = backup_files(list(files), self.context.work_dir / "sicherungen")
        written = []
        try:
            for path, data in files.items():
                write_private(path, data)
                written.append(str(path))
        except OSError as exc:
            # z. B. Datenträger voll nach der ersten Datei: Sicherung mitgeben, damit der Rücksprung greift.
            return DeployResult(False, f"Schreiben fehlgeschlagen: {exc}", written, backup=backup)
        return DeployResult(True, f"{len(files)} Datei(en) geschrieben.", names, backup=backup)

    def verify(self, bundle: CertificateBundle, assignment: Assignment) -> Result:
        """Prüft, ob die Dateien da sind und (bei PEM) das richtige Zertifikat enthalten."""
        files = self._files(bundle, assignment)
        missing = [str(p) for p in files if not p.exists()]
        if missing:
            return Result(False, "Dateien fehlen.", missing)
        fingerprint = bundle.fingerprint_sha256
        options = {"password": assignment.pfx_password, "legacy": assignment.pfx_legacy}
        for path, data in files.items():
            if path.suffix in (".pfx", ".p12") and not formats.same_content(assignment.format, data,
                                                                            path.read_bytes(), options):
                return Result(False, f"{path} enthält nicht das erwartete Zertifikat.")
        for path in files:
            if path.suffix == ".pem" and path.name.endswith(("cert.pem", "fullchain.pem", "combined.pem")):
                from cryptography import x509
                from cryptography.hazmat.primitives import hashes

                try:
                    certs = x509.load_pem_x509_certificates(path.read_bytes())
                except ValueError:
                    certs = []
                if fingerprint not in {c.fingerprint(hashes.SHA256()).hex().upper() for c in certs}:
                    return Result(False, f"{path} enthält nicht das erwartete Zertifikat.")
        return Result(True, "Dateien vorhanden und aktuell.", [str(p) for p in files])

    def rollback(self, backup: dict, assignment: Assignment) -> Result:
        steps = restore_files(backup)
        return Result(True, "Vorheriger Stand wiederhergestellt.", steps)

    def cleanup(self, bundle: CertificateBundle | None, assignment: Assignment) -> Result:
        folder = self._dir()
        if not folder.is_dir():
            return Result(True, f"Ordner {folder} gibt es nicht (mehr).")
        try:
            own = {p.name for p in self._files(bundle, assignment)} if bundle else set()
        except ValueError:
            own = set()
        steps = []
        try:
            for path in sorted(folder.iterdir()):
                leftover = path.name.startswith(".") and path.name.endswith(".neu")
                if path.is_file() and (path.name in own or leftover):
                    path.unlink()
                    steps.append(f"entfernt: {path}")
            rest = sorted(folder.iterdir())
            if rest:
                steps.extend(f"bleibt: {p}" for p in rest)
                return Result(True, f"Dateien entfernt. Ordner {folder} enthält noch andere Dateien und bleibt "
                              "bestehen.", steps)
            folder.rmdir()
        except OSError as exc:
            return Result(False, f"Dateien konnten nicht entfernt werden: {exc}", steps)
        steps.append(f"Ordner entfernt: {folder}")
        return Result(True, f"Dateien und Ordner {folder} entfernt.", steps)
