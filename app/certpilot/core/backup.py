"""Sicherung und Wiederherstellung der Datenbank.

Eine Sicherung ist eine mit gzip gepackte JSON-Datei mit allen Tabellen der
Datenbank (außer Sitzungen und Anmelde-Zwischenschritten), der Schema-Version
und wenigen Dateien aus /data, die sich nicht aus der Datenbank neu erzeugen
lassen: das ACME-Konto von lego (mit privatem Kontoschlüssel), die gelernten
SSH-Server-Schlüssel (known_hosts) und die gelernten TLS-Fingerprints
(tls_fingerprints.json, z. B. Synology).

Zugangsdaten und private Schlüssel stehen darin so verschlüsselt wie in der
Datenbank. Die Dateien aus /data werden seit Format 2 vollständig mit dem
Hauptschlüssel verschlüsselt (AES-256-GCM wie in der Datenbank). Zum
Einspielen braucht es deshalb denselben Hauptschlüssel (CERTPILOT_SECRET_KEY).
Damit das vorher auffällt, enthält die Sicherung einen mit dem Hauptschlüssel
verschlüsselten Prüfwert; außerdem werden vor jeder Änderung alle Dateien
probeweise entschlüsselt.

Format 1 (bis 0.21.0) enthielt die Dateien nur Base64-kodiert, also auch den
ACME-Kontoschlüssel lesbar. Solche Sicherungen lassen sich weiter einspielen
(sonst wäre eine alte Sicherung im Notfall wertlos); dabei erscheint ein
Hinweis, danach eine neue Sicherung zu erstellen und die alten zu löschen.

Die Sicherung hängt nicht von PostgreSQL-Werkzeugen ab (pg_dump im Container
müsste zur Serverversion passen) und lässt sich auch in eine neuere
CertPilot-Version einspielen: erst wird das Schema auf den Stand der
Sicherung gebracht, dann werden die Daten eingefügt, dann wird migriert.

Einspielen geht nur auf der Kommandozeile (certpilot sicherung-einspielen),
weil dabei alle Daten ersetzt werden.
"""

import base64
import gzip
import json
import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import Engine, MetaData, inspect, select, text
from sqlalchemy.orm import Session

from certpilot import __version__
from certpilot.core.crypto import DecryptionError
from certpilot.core.instances import get_box
from certpilot.db.base import Base
from certpilot.db.migrate import alembic_config, current_revision, head_revision
from certpilot.modules.common.files import write_private
from certpilot.settings import get_settings

FORMAT = "certpilot-sicherung"
FORMAT_VERSION = 2
# Dateien aus /data, die in eine Sicherung gehören (relativ zu /data). Nur diese
# werden gesichert und beim Einspielen geschrieben.
TRUST_FILES = ("known_hosts", "tls_fingerprints.json")
# Kurzlebiges, das nach einer Wiederherstellung ohnehin ungültig ist
SKIP_TABLES = {"login_sessions", "auth_challenges"}
KEY_CHECK = "certpilot-sicherung"
NAME_PATTERN = re.compile(r"^certpilot-(auto-)?\d{8}-\d{6}\.json\.gz$")
AUTO_EVERY = timedelta(hours=24) - timedelta(minutes=10)


class BackupError(Exception):
    pass


@dataclass
class BackupFile:
    name: str
    size: int
    created_at: datetime
    automatic: bool


# --- Werte für JSON ---------------------------------------------------------------

def _encode(value):
    if isinstance(value, datetime):
        return {"$dt": value.isoformat()}
    if isinstance(value, bytes | bytearray | memoryview):
        return {"$b64": base64.b64encode(bytes(value)).decode()}
    return value


def _decode(value):
    if isinstance(value, dict) and len(value) == 1:
        if "$dt" in value:
            parsed = datetime.fromisoformat(value["$dt"])
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        if "$b64" in value:
            return base64.b64decode(value["$b64"])
    return value


# --- Dateien aus /data --------------------------------------------------------------

def allowed_file(relative: str) -> bool:
    """Gehört diese Datei (Pfad relativ zu /data) in eine Sicherung?

    lego/accounts/… (ACME-Konto) und module/<art>/<id>/known_hosts bzw.
    tls_fingerprints.json (gelerntes Vertrauen der Ziele). Sonst nichts.
    """
    parts = Path(relative).parts
    if any(part in ("", ".", "..") for part in parts) or Path(relative).is_absolute():
        return False
    if len(parts) >= 3 and parts[:2] == ("lego", "accounts"):
        return True
    return (len(parts) == 4 and parts[0] == "module" and parts[1] in ("target", "dns") and parts[2].isdigit()
            and parts[3] in TRUST_FILES)


def _data_files() -> list[Path]:
    """ACME-Konto (lego/accounts) und gelerntes Vertrauen der Ziele (known_hosts, tls_fingerprints.json)."""
    data = get_settings().data_dir
    files = []
    accounts = data / "lego" / "accounts"
    if accounts.is_dir():
        files += [p for p in accounts.rglob("*") if p.is_file() and not p.is_symlink()]
    module_dir = data / "module"
    if module_dir.is_dir():
        for name in TRUST_FILES:
            files += [p for p in module_dir.glob(f"*/*/{name}") if p.is_file() and not p.is_symlink()]
    return sorted(p for p in files if allowed_file(str(p.relative_to(data))))


# --- Erstellen ----------------------------------------------------------------------

def create(db: Session) -> bytes:
    """Erzeugt eine Sicherung (gzip-JSON) aus dem aktuellen Stand der Datenbank."""
    tables = {}
    for table in Base.metadata.sorted_tables:
        if table.name in SKIP_TABLES:
            continue
        rows = db.execute(select(table)).mappings().all()
        tables[table.name] = [{key: _encode(value) for key, value in row.items()} for row in rows]
    data_dir = get_settings().data_dir
    box = get_box()
    # Jede Datei einzeln verschlüsselt; der Pfad ist an den Inhalt gebunden (steht mit im Klartext davor),
    # damit sich Inhalte beim Einspielen nicht unbemerkt auf andere Dateien umhängen lassen.
    files = {str(p.relative_to(data_dir)): box.encrypt(f"{p.relative_to(data_dir)}\n"
                                                        f"{base64.b64encode(p.read_bytes()).decode()}")
             for p in _data_files()}
    document = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "app_version": __version__,
        "schema_revision": current_revision(db.get_bind()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "key_check": get_box().encrypt(KEY_CHECK),
        "tables": tables,
        "files_encrypted": files,
    }
    return gzip.compress(json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode())


def summary(document: dict) -> str:
    counts = {name: len(rows) for name, rows in document["tables"].items()}
    parts = [f"{counts.get('certificates', 0)} Zertifikat(e)", f"{counts.get('module_instances', 0)} Ziel(e)/DNS-Zugang/-Zugänge",
             f"{counts.get('assignments', 0)} Zuweisung(en)", f"{counts.get('users', 0)} Benutzer"]
    return ", ".join(parts)


# --- Ablage in /backups ---------------------------------------------------------------

def backups_dir() -> Path:
    return get_settings().backups_dir


def list_files() -> list[BackupFile]:
    folder = backups_dir()
    if not folder.is_dir():
        return []
    result = []
    for path in folder.iterdir():
        if path.is_file() and NAME_PATTERN.match(path.name):
            stat = path.stat()
            result.append(BackupFile(path.name, stat.st_size,
                                     datetime.fromtimestamp(stat.st_mtime, timezone.utc),
                                     path.name.startswith("certpilot-auto-")))
    return sorted(result, key=lambda f: f.name.replace("auto-", ""), reverse=True)


def path_of(name: str) -> Path:
    """Pfad einer Sicherung in /backups; nur Namen, die CertPilot selbst vergibt."""
    if not NAME_PATTERN.match(name):
        raise BackupError("Unbekannte Sicherungsdatei.")
    path = backups_dir() / name
    if not path.is_file():
        raise BackupError("Diese Sicherung gibt es nicht (mehr).")
    return path


def save(db: Session, automatic: bool = False) -> BackupFile:
    """Erzeugt eine Sicherung und legt sie in /backups ab."""
    folder = backups_dir()
    if not folder.is_dir() or not os.access(folder, os.W_OK):
        raise BackupError(f"Der Ordner {folder} fehlt oder ist nicht beschreibbar (siehe Installation).")
    content = create(db)
    now = datetime.now(timezone.utc)
    name = f"certpilot-{'auto-' if automatic else ''}{now:%Y%m%d-%H%M%S}.json.gz"
    write_private(folder / name, content)
    return BackupFile(name, len(content), now, automatic)


def prune(keep: int) -> list[str]:
    """Löscht alte automatische Sicherungen, die neuesten `keep` bleiben. Eigene bleiben immer."""
    auto = [f for f in list_files() if f.automatic]
    removed = []
    for old in auto[keep:]:
        (backups_dir() / old.name).unlink(missing_ok=True)
        removed.append(old.name)
    return removed


def auto_due(now: datetime | None = None) -> bool:
    now = now or datetime.now(timezone.utc)
    auto = [f for f in list_files() if f.automatic]
    return not auto or now - auto[0].created_at >= AUTO_EVERY


# --- Einspielen -------------------------------------------------------------------

def read(content: bytes) -> dict:
    try:
        document = json.loads(gzip.decompress(content))
    except (OSError, ValueError) as exc:
        raise BackupError(f"Keine lesbare CertPilot-Sicherung: {exc}") from None
    if not isinstance(document, dict) or document.get("format") != FORMAT:
        raise BackupError("Keine CertPilot-Sicherung.")
    if document.get("format_version", 0) > FORMAT_VERSION:
        raise BackupError("Die Sicherung stammt von einer neueren CertPilot-Version. Erst CertPilot aktualisieren.")
    return document


def decrypt_files(document: dict) -> dict[str, bytes]:
    """Dateien der Sicherung (Pfad relativ zu /data → Inhalt). Wirft BackupError bei falschem Schlüssel."""
    if document.get("format_version", 1) < 2:
        return {name: base64.b64decode(value) for name, value in (document.get("files") or {}).items()}
    box = get_box()
    result = {}
    for name, value in (document.get("files_encrypted") or {}).items():
        try:
            path, _, encoded = box.decrypt(value).partition("\n")
        except (DecryptionError, ValueError):
            raise BackupError(f"Die Datei {name} in der Sicherung lässt sich nicht entschlüsseln (falscher "
                              "Hauptschlüssel oder beschädigte Sicherung).") from None
        if path != name:
            raise BackupError(f"Die Datei {name} in der Sicherung ist beschädigt (Pfad passt nicht).")
        result[name] = base64.b64decode(encoded)
    return result


def notes(document: dict) -> list[str]:
    """Hinweise zur Sicherung, die das Einspielen nicht verhindern."""
    if document.get("format_version", 1) < 2 and document.get("files"):
        return ["Diese Sicherung stammt von CertPilot 0.21.0 oder älter. Darin steht der private Schlüssel des "
                "ACME-Kontos unverschlüsselt. Nach dem Einspielen eine neue Sicherung erstellen und die alten "
                "Sicherungen löschen."]
    return []


def check(document: dict) -> list[str]:
    """Probleme, die das Einspielen verhindern (leer = in Ordnung). Ändert nichts."""
    problems = []
    revision = document.get("schema_revision")
    script = ScriptDirectory.from_config(alembic_config())
    known = {r.revision for r in script.walk_revisions()}
    if revision not in known:
        problems.append(f"Die Sicherung hat das Datenbankschema {revision}, das diese CertPilot-Version nicht "
                        "kennt. Erst CertPilot auf die Version der Sicherung "
                        f"({document.get('app_version')}) oder neuer aktualisieren.")
    try:
        if get_box().decrypt(document.get("key_check", "")) != KEY_CHECK:
            raise DecryptionError("falscher Prüfwert")
    except (DecryptionError, ValueError):
        problems.append("Der Hauptschlüssel (CERTPILOT_SECRET_KEY) passt nicht zur Sicherung. Zugangsdaten und "
                        "private Schlüssel wären danach nicht lesbar. Den Hauptschlüssel der gesicherten "
                        "Installation in die .env eintragen.")
        return problems
    try:
        decrypt_files(document)
    except (BackupError, ValueError) as exc:
        problems.append(str(exc) if isinstance(exc, BackupError) else f"Dateien der Sicherung beschädigt: {exc}")
    return problems


def _drop_everything(engine: Engine) -> None:
    meta = MetaData()
    meta.reflect(bind=engine)
    meta.drop_all(bind=engine)


def _upgrade(engine: Engine, revision: str) -> None:
    config = alembic_config()
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, revision)


def _reset_sequences(connection, meta: MetaData) -> None:
    """PostgreSQL: Zähler der id-Spalten hinter den höchsten eingespielten Wert setzen."""
    if connection.dialect.name != "postgresql":
        return
    for table in meta.sorted_tables:
        if "id" in table.c and table.c.id.autoincrement is not False:
            connection.execute(text(
                f"SELECT setval(pg_get_serial_sequence('{table.name}', 'id'), "
                f"COALESCE((SELECT MAX(id) FROM {table.name}), 0) + 1, false)"))


def restore(engine: Engine, document: dict) -> str:
    """Ersetzt alle Daten durch die Sicherung. Gibt eine Zusammenfassung zurück."""
    problems = check(document)
    if problems:
        raise BackupError(" ".join(problems))
    files = decrypt_files(document)  # vor dem Löschen: ein Fehler hier lässt die Datenbank unverändert
    revision = document["schema_revision"]
    _drop_everything(engine)
    _upgrade(engine, revision)
    meta = MetaData()
    meta.reflect(bind=engine)
    with engine.begin() as connection:
        for table in meta.sorted_tables:
            rows = document["tables"].get(table.name) or []
            if not rows:
                continue
            columns = set(table.c.keys())
            connection.execute(table.insert(), [
                {k: _decode(v) for k, v in row.items() if k in columns} for row in rows])
        _reset_sequences(connection, meta)
    _upgrade(engine, "head")
    _restore_files(files)
    _rewrite_archives(engine)
    return summary(document)


def _restore_files(files: dict[str, bytes]) -> None:
    data = get_settings().data_dir.resolve()
    for relative, content in files.items():
        if not allowed_file(relative):
            continue  # nur ACME-Konto und Vertrauensdateien der Ziele
        target = (data / relative).resolve()
        if data not in target.parents:
            continue  # nur innerhalb von /data (auch nicht über Symlinks hinaus)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_private(target, content)


def _rewrite_archives(engine: Engine) -> None:
    """Schreibt die Zertifikatsordner unter /certs aus der Datenbank neu."""
    from sqlalchemy.orm import sessionmaker

    from certpilot.core import certificates
    from certpilot.db.models import Certificate

    box = get_box()
    with sessionmaker(bind=engine)() as db:
        for cert in db.scalars(select(Certificate)):
            for version in reversed(cert.versions):  # älteste zuerst, „aktuell“ zeigt am Ende auf die neueste
                certificates.write_archive(cert, version, certificates.version_bundle(version, box))


def schema_is_current(engine: Engine) -> bool:
    return inspect(engine).has_table("alembic_version") and current_revision(engine) == head_revision()
