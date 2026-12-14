"""Sicherung und Wiederherstellung der Datenbank.

Eine Sicherung ist eine mit gzip gepackte JSON-Datei mit allen Tabellen der
Datenbank (außer Sitzungen und Anmelde-Zwischenschritten), der Schema-Version
und wenigen Dateien aus /data, die sich nicht aus der Datenbank neu erzeugen
lassen: das ACME-Konto von lego und die gelernten SSH-Server-Schlüssel.

Zugangsdaten und private Schlüssel stehen darin so verschlüsselt wie in der
Datenbank. Zum Einspielen braucht es deshalb denselben Hauptschlüssel
(CERTPILOT_SECRET_KEY). Damit das vorher auffällt, enthält die Sicherung einen
mit dem Hauptschlüssel verschlüsselten Prüfwert.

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
FORMAT_VERSION = 1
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

def _data_files() -> list[Path]:
    """ACME-Konto (lego/accounts) und gelernte SSH-Server-Schlüssel (known_hosts)."""
    data = get_settings().data_dir
    files = []
    accounts = data / "lego" / "accounts"
    if accounts.is_dir():
        files += [p for p in accounts.rglob("*") if p.is_file()]
    module_dir = data / "module"
    if module_dir.is_dir():
        files += [p for p in module_dir.rglob("known_hosts") if p.is_file()]
    return sorted(files)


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
    files = {str(p.relative_to(data_dir)): base64.b64encode(p.read_bytes()).decode() for p in _data_files()}
    document = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "app_version": __version__,
        "schema_revision": current_revision(db.get_bind()),
        "created_at": datetime.now(timezone.utc).isoformat(),
        "key_check": get_box().encrypt(KEY_CHECK),
        "tables": tables,
        "files": files,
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


def check(document: dict) -> list[str]:
    """Probleme, die das Einspielen verhindern (leer = in Ordnung)."""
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
    _restore_files(document.get("files") or {})
    _rewrite_archives(engine)
    return summary(document)


def _restore_files(files: dict[str, str]) -> None:
    data = get_settings().data_dir.resolve()
    for relative, encoded in files.items():
        target = (data / relative).resolve()
        if data not in target.parents:
            continue  # nur innerhalb von /data
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        write_private(target, base64.b64decode(encoded))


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
