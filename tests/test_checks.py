"""Tests: regelmäßige Prüfung der Zuweisungen (core/checks.py, Planer, API, Benachrichtigung)."""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from certpilot.core import app_settings, checks, deploy, jobs
from certpilot.db.models import AppSetting, Event
from certpilot.settings import get_settings
from tests.test_notify import configure, make_assignment, make_cert, sent  # noqa: F401 (Fixture)


def _deployed(db):
    cert = make_cert(db)
    a = make_assignment(db, cert)
    assert deploy.run_deployment(db, a, "admin", "test").success
    return a


def _file():
    return get_settings().data_dir / "export" / "web" / "fullchain.pem"


def _settings(db, **values):
    for key, value in values.items():
        db.merge(AppSetting(key=key, value=value))
    db.commit()


def test_verteilung_zaehlt_als_pruefung(db):
    a = _deployed(db)
    assert a.check_ok is True and a.check_at is not None
    # Gerade geprüft: nichts fällig
    assert checks.due_checks(db, app_settings.load(db)) == []
    later = datetime.now(timezone.utc) + timedelta(hours=24)
    assert checks.due_checks(db, app_settings.load(db), later) == [a]


def test_abstand_und_ausgeschaltet(db):
    a = _deployed(db)
    in_7h = datetime.now(timezone.utc) + timedelta(hours=7)
    assert checks.due_checks(db, app_settings.load(db), in_7h) == []
    _settings(db, check_interval="6")
    assert checks.due_checks(db, app_settings.load(db), in_7h) == [a]
    _settings(db, check_interval="off")
    assert checks.due_checks(db, app_settings.load(db), in_7h + timedelta(days=30)) == []


def test_nicht_verteilte_oder_fehlerhafte_werden_nicht_geprueft(db):
    cert = make_cert(db)
    a = make_assignment(db, cert)
    later = datetime.now(timezone.utc) + timedelta(days=2)
    assert checks.due_checks(db, app_settings.load(db), later) == []  # nie verteilt
    deploy.run_deployment(db, a, "admin", "test")
    a.last_success = False
    db.commit()
    assert checks.due_checks(db, app_settings.load(db), later) == []


def test_abweichung_wird_erkannt_und_gemeldet(db, sent):
    configure(db)
    a = _deployed(db)
    _file().write_text("von Hand ersetzt")
    assert checks.run_check(db, a, None) is False
    assert a.check_ok is False and "nicht das erwartete Zertifikat" in a.check_message
    event = db.scalars(select(Event).where(Event.category == "pruefung")).all()[-1]
    assert not event.success
    assert [s for _, s, _ in sent] == ["[CertPilot] Prüfung fehlgeschlagen: Wildcard → Export"]
    # Am selben Tag keine zweite Mail
    checks.run_check(db, a, None)
    assert len(sent) == 1
    # Wieder in Ordnung: Entwarnung
    deploy.run_deployment(db, a, "admin", "test")
    assert a.check_ok is True
    assert sent[-1][1] == "[CertPilot] Prüfung wieder in Ordnung: Wildcard → Export"


def test_manuelle_pruefung_ohne_mail(db, sent):
    configure(db)
    a = _deployed(db)
    _file().unlink()
    assert checks.run_check(db, a, "admin") is False
    assert a.check_message == "Dateien fehlen." and sent == []


def test_planer_reiht_pruefung_ein_und_verteilt_auf_wunsch_neu(engine, db):
    a = _deployed(db)
    a.check_at = datetime.now(timezone.utc) - timedelta(days=2)
    db.commit()
    _file().write_text("kaputt")
    from sqlalchemy.orm import sessionmaker

    runner = jobs.JobRunner(sessionmaker(bind=engine), synchronous=True)
    assert runner.check_due() == ["Prüfung Wildcard → Export", "Sicherung"]
    db.expire_all()
    assert a.check_ok is False and _file().read_text() == "kaputt"

    _settings(db, check_redeploy=True)
    a.check_at = datetime.now(timezone.utc) - timedelta(days=2)
    db.commit()
    runner.check_due()
    db.expire_all()
    assert a.check_ok is True and "BEGIN CERTIFICATE" in _file().read_text()
    assert a.deployments[0].reason == "automatisch: regelmäßige Prüfung fehlgeschlagen"


def test_api_jetzt_pruefen(api, db):
    a = _deployed(db)
    r = api.post(f"/api/assignments/{a.id}/check")
    assert r.status_code == 202, r.text
    data = r.json()
    assert data["check_ok"] is True and data["check_message"] == "Dateien vorhanden und aktuell."
    assert data["check_steps"]
    _file().write_text("kaputt")
    data = api.post(f"/api/assignments/{a.id}/check").json()
    assert data["check_ok"] is False
    assert api.get("/api/overview").json()["assignments"]["failed"] == 1


def test_api_pruefen_ohne_verteilung(api, db):
    a = make_assignment(db, make_cert(db))
    r = api.post(f"/api/assignments/{a.id}/check")
    assert r.status_code == 400 and "noch keine Version verteilt" in r.json()["detail"]
