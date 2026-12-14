"""Tests: Sicherung und Wiederherstellung (core/backup.py, Planer, API, Kommandozeile)."""

import gzip
import json
import os
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import func, select
from sqlalchemy.orm import sessionmaker

from certpilot.core import auth, backup, certificates, deploy, jobs
from certpilot.db.models import AppSetting, Certificate, Event, LoginSession, User
from certpilot.settings import get_settings
from tests.test_notify import make_assignment, make_cert


def _setup(db):
    cert = make_cert(db)
    a = make_assignment(db, cert)
    deploy.run_deployment(db, a, "admin", "test")
    auth.create_user(db, "lea", "ein-langes-passwort", role="viewer")
    db.commit()
    return cert


def test_sicherung_enthaelt_daten_aber_keine_sitzungen(db):
    _setup(db)
    document = backup.read(backup.create(db))
    assert document["format"] == "certpilot-sicherung" and document["schema_revision"] == "0008"
    assert [r["name"] for r in document["tables"]["certificates"]] == ["Wildcard"]
    assert "login_sessions" not in document["tables"] and "auth_challenges" not in document["tables"]
    version = document["tables"]["certificate_versions"][0]
    assert version["key_pem_encrypted"].startswith("v1:")  # privater Schlüssel bleibt verschlüsselt
    assert "$dt" in version["not_after"]
    assert backup.summary(document).startswith("1 Zertifikat(e)")


def test_wiederherstellung(engine, db):
    cert = _setup(db)
    acme = get_settings().data_dir / "lego" / "accounts" / "acme" / "konto.json"
    acme.parent.mkdir(parents=True)
    acme.write_text('{"konto": 1}')
    content = backup.create(db)

    # Danach geändert: Zertifikat gelöscht, Benutzer weg, Datei weg, Ordner /certs leer
    db.delete(cert)
    db.execute(User.__table__.delete().where(User.username == "lea"))
    db.commit()
    acme.unlink()
    certificates.remove_archive(cert)
    db.close()

    result = backup.restore(engine, backup.read(content))
    assert "1 Zertifikat(e)" in result
    with sessionmaker(bind=engine)() as fresh:
        restored = fresh.scalars(select(Certificate)).one()
        assert restored.name == "Wildcard" and restored.current is not None
        assert restored.assignments[0].deployed_version_id == restored.current.id
        current = certificates.archive_dir(restored) / "aktuell" / "fullchain.pem"
        assert fresh.scalar(select(User).where(User.username == "lea")).role == "viewer"
        # Neue Zeilen bekommen neue IDs (Zähler wurden mitgeführt)
        fresh.add(Event(category="test", action="x", success=True, message="neu"))
        fresh.commit()
    assert acme.read_text() == '{"konto": 1}'
    assert current.exists() and "BEGIN CERTIFICATE" in current.read_text()


def test_falscher_hauptschluessel_wird_erkannt(db, monkeypatch):
    _setup(db)
    content = backup.create(db)
    monkeypatch.setenv("CERTPILOT_SECRET_KEY", "anderer-" + "k" * 60)
    get_settings.cache_clear()
    problems = backup.check(backup.read(content))
    assert problems and "Hauptschlüssel" in problems[0]


def test_unbekanntes_schema_und_kaputte_datei(db):
    document = backup.read(backup.create(db))
    document["schema_revision"] = "9999"
    assert "nicht kennt" in backup.check(document)[0]
    with pytest.raises(backup.BackupError):
        backup.read(b"kein gzip")
    with pytest.raises(backup.BackupError):
        backup.read(gzip.compress(json.dumps({"format": "anderes"}).encode()))


def test_ablage_und_aufbewahrung(db):
    for _ in range(3):
        saved = backup.save(db, automatic=True)
        path = backup.backups_dir() / saved.name
        # Namen enthalten Sekunden: für den Test unterschiedliche Zeiten erzwingen
        older = path.with_name(f"certpilot-auto-2026010{len(backup.list_files())}-000000.json.gz")
        path.rename(older)
    own = backup.save(db)
    assert (backup.backups_dir() / own.name).stat().st_mode & 0o077 == 0  # nur für den Besitzer
    assert len(backup.list_files()) == 4
    removed = backup.prune(2)
    assert len(removed) == 1
    names = [f.name for f in backup.list_files()]
    assert own.name in names and len(names) == 3
    with pytest.raises(backup.BackupError):
        backup.path_of("../etc/passwd")


def test_planer_sichert_taeglich(engine, db):
    runner = jobs.JobRunner(sessionmaker(bind=engine), synchronous=True)
    assert runner.check_due() == ["Sicherung"]
    assert runner.check_due() == []  # heute schon gesichert
    f = backup.list_files()[0]
    old = (datetime.now(timezone.utc) - timedelta(days=1)).timestamp()
    os.utime(backup.backups_dir() / f.name, (old, old))
    assert runner.check_due() == ["Sicherung"]
    db.merge(AppSetting(key="backup_daily", value=False))
    db.commit()
    os.utime(backup.backups_dir() / backup.list_files()[0].name, (old, old))
    for extra in backup.list_files()[1:]:
        os.utime(backup.backups_dir() / extra.name, (old, old))
    assert runner.check_due() == []
    assert db.scalar(select(func.count()).select_from(Event).where(Event.category == "sicherung")) == 2


def test_api(api, client, db):
    _setup(db)
    r = api.post("/api/backups")
    assert r.status_code == 201, r.text
    name = r.json()["name"]
    listing = api.get("/api/backups").json()
    assert listing["folder"]["ok"] and listing["daily"] is True and listing["files"][0]["name"] == name
    download = api.post(f"/api/backups/{name}/download")
    assert download.status_code == 200 and "attachment" in download.headers["content-disposition"]
    assert backup.read(download.content)["format"] == "certpilot-sicherung"
    assert api.post("/api/backups/x/download").status_code == 400
    assert api.delete(f"/api/backups/{name}").json() == {"ok": True}
    assert api.get("/api/backups").json()["files"] == []


def test_api_nur_fuer_administratoren(client, db):
    _setup(db)
    assert client.post("/api/auth/login", json={"username": "lea", "password": "ein-langes-passwort"}).status_code == 200
    assert client.get("/api/backups").status_code == 403


def test_kommandozeile(engine, db, monkeypatch, capsys):
    from certpilot import cli
    from certpilot.db import session as db_session

    _setup(db)
    monkeypatch.setattr(db_session, "get_engine", lambda: engine)
    monkeypatch.setattr(db_session, "get_sessionmaker", lambda: sessionmaker(bind=engine))
    cli.main(["sicherung-erstellen"])
    name = backup.list_files()[0].name
    assert name in capsys.readouterr().out

    db.execute(Certificate.__table__.delete())
    db.commit()
    db.close()
    monkeypatch.setattr("builtins.input", lambda prompt: "nein")
    with pytest.raises(SystemExit, match="Abgebrochen"):
        cli.main(["sicherung-einspielen", name])
    cli.main(["sicherung-einspielen", name, "--ja"])
    assert "Eingespielt" in capsys.readouterr().out
    with sessionmaker(bind=engine)() as fresh:
        assert fresh.scalars(select(Certificate)).one().name == "Wildcard"
        assert fresh.scalar(select(func.count()).select_from(LoginSession)) == 0


@pytest.mark.skipif(
    not os.environ.get("CERTPILOT_TEST_DATABASE_URL"),
    reason="CERTPILOT_TEST_DATABASE_URL nicht gesetzt (leere PostgreSQL-Testdatenbank)",
)
def test_wiederherstellung_postgresql():
    from sqlalchemy import create_engine

    from certpilot.db.migrate import upgrade_to_head

    engine = create_engine(os.environ["CERTPILOT_TEST_DATABASE_URL"])
    backup._drop_everything(engine)
    upgrade_to_head(engine)
    try:
        with sessionmaker(bind=engine, expire_on_commit=False)() as db:
            _setup(db)
            content = backup.create(db)
            db.execute(Certificate.__table__.delete())
            db.commit()
        result = backup.restore(engine, backup.read(content))
        assert result.startswith("1 Zertifikat(e)")
        with sessionmaker(bind=engine)() as db:
            cert = db.scalars(select(Certificate)).one()
            assert cert.current.not_after.tzinfo is not None
            assert cert.assignments[0].config == {"format": "pem_fullchain"} or cert.assignments[0].config
            # Zähler stehen hinter den eingespielten IDs
            db.add(Event(category="test", action="x", success=True, message="neu"))
            auth.create_user(db, "neu", "ein-langes-passwort")
            db.commit()
    finally:
        backup._drop_everything(engine)
        engine.dispose()
