"""Gemeinsame Test-Hilfen.

Die Tests laufen mit SQLite in einer temporären Datei, damit sie ohne
PostgreSQL funktionieren. Das Schema wird dabei über die echten Migrationen
erzeugt. Optional werden die Migrationen zusätzlich gegen PostgreSQL getestet
(Umgebungsvariable CERTPILOT_TEST_DATABASE_URL, siehe test_migrations.py).
"""

import stat
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker

from certpilot.db.migrate import upgrade_to_head
from certpilot.settings import Settings, get_settings


@pytest.fixture
def settings(tmp_path) -> Settings:
    """Einstellungen mit temporären Ordnern statt /data, /certs, /logs."""
    dirs = {}
    for name in ("data", "certs", "logs", "backups"):
        d = tmp_path / name
        d.mkdir(mode=0o700)
        dirs[name] = d
    return Settings(
        postgres_password="test-passwort",
        CERTPILOT_SECRET_KEY="x" * 64,
        CERTPILOT_DATA_DIR=dirs["data"],
        CERTPILOT_CERTS_DIR=dirs["certs"],
        CERTPILOT_LOGS_DIR=dirs["logs"],
        CERTPILOT_BACKUPS_DIR=dirs["backups"],
    )


@pytest.fixture
def engine(tmp_path):
    """SQLite-Datenbank mit aktuellem Schema (über die Migrationen erzeugt)."""
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")

    @event.listens_for(engine, "connect")
    def _foreign_keys(dbapi_connection, _record):
        dbapi_connection.execute("PRAGMA foreign_keys=ON")

    upgrade_to_head(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def db(engine):
    with sessionmaker(bind=engine, expire_on_commit=False)() as session:
        yield session


@pytest.fixture
def fake_lego(tmp_path, monkeypatch):
    """Ersetzt lego durch tests/fake_lego.py. Gibt den Pfad des Skripts zurück."""
    script = tmp_path / "lego"
    source = Path(__file__).with_name("fake_lego.py").read_text()
    # Pfad zum App-Code fest eintragen, damit das Skript make_test_bundle importieren kann.
    source = source.replace('os.environ["FAKE_LEGO_APP"]', repr(str(Path(__file__).parents[1] / "app")))
    script.write_text(f"#!{sys.executable}\n" + source)
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    monkeypatch.setenv("CERTPILOT_LEGO_BINARY", str(script))
    get_settings.cache_clear()
    return script


# --- Weboberfläche / API ----------------------------------------------------------

API_PASSWORD = "ein-langes-passwort"


@pytest.fixture
def client(engine, monkeypatch):
    """Nicht angemeldeter API-Client (HTTPS, mit dem CSRF-Header der Oberfläche)."""
    from fastapi.testclient import TestClient

    from certpilot import main
    from certpilot.core import jobs, status
    from certpilot.core.status import CheckResult
    from certpilot.db.session import get_db

    factory = sessionmaker(bind=engine, expire_on_commit=False)

    def _get_db():
        with factory() as session:
            yield session

    main.app.dependency_overrides[get_db] = _get_db
    monkeypatch.setattr(status, "run_default_checks", lambda: [CheckResult("Datenbank", True, "PostgreSQL 18 erreichbar")])
    status.reset_cache()
    # Aufgaben (Ausstellung, Verteilung) laufen in Tests sofort und im selben Thread.
    jobs.set_runner(jobs.JobRunner(factory, synchronous=True))
    # Cookies sind "Secure" und werden nur über HTTPS gesendet.
    yield TestClient(main.app, base_url="https://testserver", headers={"X-CertPilot-Request": "1"})
    main.app.dependency_overrides.clear()
    jobs.set_runner(None)


@pytest.fixture
def user(db):
    from certpilot.core import auth

    auth.create_user(db, "admin", API_PASSWORD)
    db.commit()


@pytest.fixture
def api(client, user):
    """Angemeldeter API-Client."""
    response = client.post("/api/auth/login", json={"username": "admin", "password": API_PASSWORD})
    assert response.status_code == 200, response.text
    return client
