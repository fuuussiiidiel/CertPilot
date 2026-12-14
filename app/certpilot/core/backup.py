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

Seit Format 3 trägt die Sicherung eine Prüfsumme (HMAC-SHA256 über das ganze
Dokument, Schlüssel aus dem Hauptschlüssel abgeleitet). Eine veränderte
Sicherung – etwa eine eingeschmuggelte Benutzerzeile – wird vor jeder
Änderung abgelehnt.

Das Einspielen läuft in einer einzigen Datenbank-Transaktion (PostgreSQL
kann auch Schemaänderungen zurückrollen): Scheitert ein Schritt, bleibt die
Datenbank, wie sie war. Vorher legt CertPilot automatisch eine Sicherung des
aktuellen Stands ab (certpilot-vor-einspielen-…).

Format 1 (bis 0.21.0) enthielt die Dateien nur Base64-kodiert, also auch den
ACME-Kontoschlüssel lesbar. Solche Sicherungen lassen sich weiter einspielen
(sonst wäre eine alte Sicherung im Notfall wertlos); dabei erscheint ein
Hinweis, danach eine neue Sicherung zu erstellen und die alten zu löschen.
Format 1 und 2 haben noch keine Prüfsumme; auch dazu erscheint ein Hinweis.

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
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, Engine, MetaData, inspect, select, text
from sqlalchemy.orm import Session

from certpilot import __version__
from certpilot.core.crypto import DecryptionError
from certpilot.core.instances import get_box
from certpilot.db.base import Base
from certpilot.db.migrate import alembic_config, current_revision, head_revision
from certpilot.modules.common.files import write_private
from certpilot.settings import get_settings

FORMAT = "certpilot-sicherung"
FORMAT_VERSION = 3
# Dateien aus /data, die in eine Sicherung gehören (relativ zu /data). Nur diese
# werden gesichert und beim Einspielen geschrieben.
TRUST_FILES = ("known_hosts", "tls_fingerprints.json")
# Kurzlebiges, das nach einer Wiederherstellung ohnehin ungültig ist
SKIP_TABLES = {"login_sessions", "auth_challenges"}
KEY_CHECK = "certpilot-sicherung"
NAME_PATTERN = re.compile(r"^certpilot-(auto-|vor-einspielen-)?(\d{8}-\d{6}(?:-\d{1,3})?)\.json\.gz$")
ENCRYPTED_VALUE = re.compile(r"^v1:[A-Za-z0-9+/]{16,}={0,2}$")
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

def _read_tables(connection: Connection) -> tuple[dict, str | None]:
    tables = {}
    for table in Base.metadata.sorted_tables:
        if table.name in SKIP_TABLES:
            continue
        rows = connection.execute(select(table)).mappings().all()
        tables[table.name] = [{key: _encode(value) for key, value in row.items()} for row in rows]
    return tables, MigrationContext.configure(connection).get_current_revision()


def _snapshot(db: Session) -> tuple[dict, str | None]:
    """Alle Tabellen aus einem einzigen, nur lesenden Schnappschuss.

    PostgreSQL: REPEATABLE READ, READ ONLY – eine gleichzeitig laufende Verlängerung
    oder Änderung kann die Sicherung so nicht halb erfassen (z. B. eine Version ohne
    ihr Zertifikat).
    """
    bind = db.get_bind()
    if isinstance(bind, Connection):
        return _read_tables(bind)
    with bind.connect() as connection:
        if connection.dialect.name == "postgresql":
            connection = connection.execution_options(isolation_level="REPEATABLE READ",
                                                      postgresql_readonly=True)
        with connection.begin():
            return _read_tables(connection)


def _canonical(document: dict) -> bytes:
    """Bytes, über die die Prüfsumme läuft: alles außer der Prüfsumme selbst, fest sortiert."""
    body = {key: value for key, value in document.items() if key != "mac"}
    return json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def create(db: Session) -> bytes:
    """Erzeugt eine Sicherung (gzip-JSON) aus dem aktuellen Stand der Datenbank."""
    tables, revision = _snapshot(db)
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
        "schema_revision": revision,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "key_check": box.encrypt(KEY_CHECK),
        "tables": tables,
        "files_encrypted": files,
    }
    document["mac"] = box.mac(_canonical(document))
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
    return sorted(result, key=lambda f: _sort_key(f.name), reverse=True)


def _sort_key(name: str) -> tuple:
    """Nach Zeitpunkt im Namen sortieren (mit laufender Nummer bei gleicher Sekunde)."""
    stamp = NAME_PATTERN.match(name).group(2)  # 20261214-101500 oder 20261214-101500-2
    number = stamp[16:] or "1"
    return stamp[:15], int(number)


def path_of(name: str) -> Path:
    """Pfad einer Sicherung in /backups; nur Namen, die CertPilot selbst vergibt."""
    if not NAME_PATTERN.match(name):
        raise BackupError("Unbekannte Sicherungsdatei.")
    path = backups_dir() / name
    if not path.is_file():
        raise BackupError("Diese Sicherung gibt es nicht (mehr).")
    return path


def save(db: Session, automatic: bool = False, prefix: str = "") -> BackupFile:
    """Erzeugt eine Sicherung und legt sie in /backups ab.

    prefix: "auto-" (automatisch) oder "vor-einspielen-" (vor einer Wiederherstellung).
    """
    folder = backups_dir()
    if not folder.is_dir() or not os.access(folder, os.W_OK):
        raise BackupError(f"Der Ordner {folder} fehlt oder ist nicht beschreibbar (siehe Installation).")
    prefix = "auto-" if automatic else prefix
    content = create(db)
    now = datetime.now(timezone.utc)
    stem = f"certpilot-{prefix}{now:%Y%m%d-%H%M%S}"
    # Eindeutiger Name, auch wenn zwei Sicherungen in derselben Sekunde entstehen:
    # Name exklusiv anlegen (O_EXCL), dann atomar mit dem Inhalt ersetzen.
    for number in range(1, 1000):
        name = f"{stem}.json.gz" if number == 1 else f"{stem}-{number}.json.gz"
        try:
            os.close(os.open(folder / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        except FileExistsError:
            continue
        break
    else:
        raise BackupError("Kein freier Dateiname für die Sicherung.")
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
    result = []
    version = document.get("format_version", 1)
    if version < 2 and document.get("files"):
        result.append("Diese Sicherung stammt von CertPilot 0.21.0 oder älter. Darin steht der private Schlüssel "
                      "des ACME-Kontos unverschlüsselt. Nach dem Einspielen eine neue Sicherung erstellen und die "
                      "alten Sicherungen löschen.")
    if version < 3:
        result.append("Diese Sicherung stammt von CertPilot 0.25.x oder älter und hat noch keine Prüfsumme: "
                      "Ob sie seit dem Erstellen verändert wurde, lässt sich nicht feststellen. Nur einspielen, "
                      "wenn die Datei sicher aus der eigenen Ablage stammt.")
    return result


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
    if document.get("format_version", 1) >= 3 and not get_box().mac_matches(_canonical(document),
                                                                             document.get("mac")):
        problems.append("Die Prüfsumme der Sicherung stimmt nicht: Die Datei wurde nach dem Erstellen verändert "
                        "oder ist beschädigt. Nichts eingespielt.")
        return problems
    try:
        decrypt_files(document)
    except (BackupError, ValueError) as exc:
        problems.append(str(exc) if isinstance(exc, BackupError) else f"Dateien der Sicherung beschädigt: {exc}")
    bad = _undecryptable_values(document.get("tables") or {})
    if bad:
        problems.append(f"{len(bad)} verschlüsselte(r) Wert(e) der Sicherung lassen sich nicht entschlüsseln "
                        f"(z. B. in Tabelle {bad[0]}). Falscher Hauptschlüssel oder beschädigte Sicherung.")
    return problems


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


def _undecryptable_values(tables: dict) -> list[str]:
    """Probeweise alle verschlüsselten Werte (v1:…) entschlüsseln. Gibt die Tabellen der Fehlschläge zurück."""
    box = get_box()
    failed = []
    for name, rows in tables.items():
        for row in rows:
            for value in _strings(row):
                if ENCRYPTED_VALUE.match(value):
                    try:
                        box.decrypt(value)
                    except DecryptionError:
                        failed.append(name)
    return failed


def _drop_everything(bind: Engine | Connection) -> None:
    meta = MetaData()
    meta.reflect(bind=bind)
    meta.drop_all(bind=bind)


def _upgrade(connection: Connection, revision: str) -> None:
    config = alembic_config()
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


def save_current_state(engine: Engine) -> str | None:
    """Sichert den aktuellen Stand vor dem Einspielen. Gibt den Dateinamen zurück (None: leere Datenbank)."""
    if not schema_is_current(engine):
        return None  # leere oder alte Datenbank: nichts Sinnvolles zu sichern
    from sqlalchemy.orm import sessionmaker

    try:
        with sessionmaker(bind=engine)() as db:
            return save(db, prefix="vor-einspielen-").name
    except (BackupError, OSError) as exc:
        raise BackupError(f"Der aktuelle Stand konnte vorher nicht gesichert werden, nichts eingespielt: {exc}") \
            from None


def restore(engine: Engine, document: dict, save_before: bool = True) -> str:
    """Ersetzt alle Daten durch die Sicherung. Gibt eine Zusammenfassung zurück.

    Reihenfolge: alles prüfen (Prüfsumme, Hauptschlüssel, jeder verschlüsselte Wert),
    aktuellen Stand sichern, dann Löschen, Schema, Einfügen und Migration in EINER
    Transaktion. Scheitert etwas, rollt PostgreSQL alles zurück.
    """
    problems = check(document)
    if problems:
        raise BackupError(" ".join(problems))
    files = decrypt_files(document)  # vor dem Löschen: ein Fehler hier lässt die Datenbank unverändert
    revision = document["schema_revision"]
    saved = save_current_state(engine) if save_before else None
    try:
        with engine.begin() as connection:
            _drop_everything(connection)
            _upgrade(connection, revision)
            meta = MetaData()
            meta.reflect(bind=connection)
            for table in meta.sorted_tables:
                rows = document["tables"].get(table.name) or []
                if not rows:
                    continue
                columns = set(table.c.keys())
                connection.execute(table.insert(), [
                    {k: _decode(v) for k, v in row.items() if k in columns} for row in rows])
            _reset_sequences(connection, meta)
            _upgrade(connection, "head")
    except Exception as exc:
        hint = f" Der vorherige Stand liegt in {saved}." if saved else ""
        raise BackupError(f"Einspielen fehlgeschlagen, die Datenbank wurde zurückgesetzt: {exc}.{hint}") from exc
    _restore_files(files)
    _rewrite_archives(engine)
    result = summary(document)
    if saved:
        result += f"; vorheriger Stand gesichert als {saved}"
    return result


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
