"""Systemprüfungen für die Statusseite und den Docker-Healthcheck.

Jede Prüfung liefert ein CheckResult. Prüfungen werfen keine Ausnahmen,
sondern melden Fehler im Ergebnis, damit die Statusseite immer angezeigt
werden kann.
"""

import os
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from sqlalchemy import text

from certpilot.db import migrate
from certpilot.settings import Settings, get_settings

# Öffentlicher Healthcheck: Ergebnis so lange wiederverwenden (Docker fragt alle 30 Sekunden)
HEALTH_CACHE_SECONDS = 15
_health_lock = threading.Lock()
_health_cache: tuple[float, list] | None = None

# Platzhalter aus .env.example; wer ihn nicht ersetzt, hat noch nicht konfiguriert.
PLACEHOLDER = "BITTE_AENDERN"
MIN_SECRET_KEY_LENGTH = 32


@dataclass(frozen=True)
class CheckResult:
    name: str  # Anzeigename, z. B. "Datenbank"
    ok: bool
    detail: str  # verständliche Erklärung für die Oberfläche


def check_database(engine) -> CheckResult:
    """Kann eine Verbindung zur Datenbank aufgebaut werden?"""
    try:
        with engine.connect() as conn:
            version = conn.execute(text("SHOW server_version")).scalar_one()
        return CheckResult("Datenbank", True, f"PostgreSQL {version} erreichbar")
    except Exception as exc:  # bewusst breit: jede Art von Fehler anzeigen
        return CheckResult("Datenbank", False, f"Nicht erreichbar: {exc.__class__.__name__}: {exc}")


def check_lego(lego_binary: str) -> CheckResult:
    """Ist der ACME-Client lego vorhanden und ausführbar?"""
    try:
        result = subprocess.run(
            [lego_binary, "--version"], capture_output=True, text=True, timeout=10
        )
    except FileNotFoundError:
        return CheckResult("ACME-Client (lego)", False, f"Programm '{lego_binary}' nicht gefunden")
    except subprocess.TimeoutExpired:
        return CheckResult("ACME-Client (lego)", False, "Keine Antwort innerhalb von 10 Sekunden")
    if result.returncode != 0:
        return CheckResult("ACME-Client (lego)", False, result.stderr.strip() or "Unbekannter Fehler")
    return CheckResult("ACME-Client (lego)", True, result.stdout.strip())


def check_directory(name: str, path: Path) -> CheckResult:
    """Existiert der Ordner, gehört er uns, ist er beschreibbar und nicht für alle lesbar?"""
    if not path.is_dir():
        return CheckResult(name, False, f"{path} existiert nicht")
    owner_uid = path.stat().st_uid
    if owner_uid != os.getuid():
        # Typischer Fall: Ordner als root angelegt, Container läuft aber mit PUID.
        return CheckResult(
            name,
            False,
            f"{path} gehört Benutzer-ID {owner_uid}, die App läuft als {os.getuid()} "
            "(Eigentümer korrigieren, siehe Installation)",
        )
    if not os.access(path, os.W_OK):
        return CheckResult(name, False, f"{path} ist nicht beschreibbar (Rechte/Eigentümer prüfen)")
    mode = stat.S_IMODE(path.stat().st_mode)
    if mode & stat.S_IRWXO:
        return CheckResult(
            name, False, f"{path} ist für alle Benutzer zugänglich (Rechte {mode:o}, empfohlen 700)"
        )
    return CheckResult(name, True, f"{path} in Ordnung (Rechte {mode:o})")


def check_secret_key(secret_key: str) -> CheckResult:
    """Ist ein ausreichend langer Hauptschlüssel gesetzt?"""
    name = "Hauptschlüssel"
    if not secret_key or secret_key == PLACEHOLDER:
        return CheckResult(name, False, "CERTPILOT_SECRET_KEY ist nicht gesetzt")
    if len(secret_key) < MIN_SECRET_KEY_LENGTH:
        return CheckResult(
            name, False, f"CERTPILOT_SECRET_KEY ist zu kurz (mindestens {MIN_SECRET_KEY_LENGTH} Zeichen)"
        )
    return CheckResult(name, True, "gesetzt")


def check_schema(engine) -> CheckResult:
    """Steht die Datenbank auf der neuesten Schema-Version?"""
    name = "Datenbankschema"
    try:
        current = migrate.current_revision(engine)
    except Exception as exc:
        return CheckResult(name, False, f"Nicht prüfbar: {exc.__class__.__name__}")
    head = migrate.head_revision()
    if current != head:
        return CheckResult(
            name, False, f"Version {current or 'keine'}, erwartet {head} (Container neu starten)"
        )
    return CheckResult(name, True, f"Version {current}")


def check_ui_certificate(tls_dir: Path, now=None) -> CheckResult:
    """Zeigt das HTTPS-Zertifikat der Oberfläche (Fingerprint zum Abgleich im Browser)."""
    from datetime import datetime, timezone

    from certpilot.core.ui_tls import CERT_FILE, read_info

    name = "HTTPS-Zertifikat"
    cert_path = tls_dir / CERT_FILE
    if not cert_path.exists():
        return CheckResult(name, False, f"{cert_path} fehlt (wird beim Start erzeugt)")
    try:
        info = read_info(cert_path)
    except Exception as exc:
        return CheckResult(name, False, f"Nicht lesbar: {exc}")
    now = now or datetime.now(timezone.utc)
    days_left = (info.not_after - now).days
    kind = "selbstsigniert" if info.self_signed_by_certpilot else "eigenes Zertifikat"
    detail = (
        f"{kind}, gültig bis {info.not_after:%d.%m.%Y} ({days_left} Tage), "
        f"Namen: {', '.join(info.names)}, SHA-256: {info.fingerprint_sha256}"
    )
    return CheckResult(name, days_left > 0, detail)


def run_checks(settings: Settings, engine) -> list[CheckResult]:
    """Führt alle Prüfungen aus, in der Reihenfolge der Anzeige."""
    return [
        check_database(engine),
        check_schema(engine),
        check_lego(settings.lego_binary),
        check_secret_key(settings.secret_key.get_secret_value()),
        check_ui_certificate(settings.ui_tls_dir),
        check_directory("Ordner data", settings.data_dir),
        check_directory("Ordner certs", settings.certs_dir),
        check_directory("Ordner logs", settings.logs_dir),
        check_directory("Ordner backups", settings.backups_dir),
    ]


def run_default_checks() -> list[CheckResult]:
    """Alle Prüfungen mit den Einstellungen und der Datenbank der laufenden Anwendung."""
    from certpilot.db.session import get_engine

    return run_checks(get_settings(), get_engine())


def cached_checks(max_age: float = HEALTH_CACHE_SECONDS) -> list[CheckResult]:
    """Prüfungen für den öffentlichen Healthcheck: höchstens alle max_age Sekunden wirklich ausführen.

    Gleichzeitige Aufrufe warten auf eine einzige laufende Prüfung, statt
    jeweils selbst Datenbank und lego zu starten.
    """
    global _health_cache
    with _health_lock:
        if _health_cache is None or time.monotonic() - _health_cache[0] > max_age:
            _health_cache = (time.monotonic(), run_default_checks())
        return _health_cache[1]


def reset_cache() -> None:
    global _health_cache
    with _health_lock:
        _health_cache = None
