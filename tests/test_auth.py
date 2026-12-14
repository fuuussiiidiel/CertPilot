from datetime import timedelta

import pytest
from sqlalchemy import select

from certpilot.core import auth
from certpilot.db.base import utcnow
from certpilot.db.models import Event, LoginSession

PASSWORD = "ein-langes-passwort"


@pytest.fixture
def user(db):
    u = auth.create_user(db, "admin", PASSWORD)
    db.commit()
    return u


def test_passwort_wird_gehasht(user):
    assert user.password_hash.startswith("$argon2id$")
    assert PASSWORD not in user.password_hash


def test_doppelter_benutzer_wird_abgelehnt(db, user):
    with pytest.raises(auth.AuthError, match="existiert bereits"):
        auth.create_user(db, "admin", PASSWORD)


def test_zu_kurzes_passwort_wird_abgelehnt(db):
    with pytest.raises(auth.AuthError, match="mindestens"):
        auth.create_user(db, "neu", "kurz")


def test_anmeldung_erfolgreich(db, user):
    result = auth.authenticate(db, "admin", PASSWORD)
    assert result.id == user.id and result.last_login_at is None  # erst nach dem zweiten Faktor
    auth.complete_login(db, result)
    db.commit()
    assert result.last_login_at is not None


def test_falsches_passwort_und_unbekannter_benutzer_gleiche_meldung(db, user):
    with pytest.raises(auth.AuthError) as wrong_pw:
        auth.authenticate(db, "admin", "falsch-falsch-falsch")
    with pytest.raises(auth.AuthError) as unknown:
        auth.authenticate(db, "niemand", "falsch-falsch-falsch")
    assert str(wrong_pw.value) == str(unknown.value)


def test_sperre_nach_zu_vielen_fehlversuchen(db, user):
    now = utcnow()
    for _ in range(auth.MAX_FAILED_LOGINS):
        with pytest.raises(auth.AuthError):
            auth.authenticate(db, "admin", "falsch-falsch-falsch", now=now)
    # Jetzt ist auch das richtige Passwort gesperrt …
    with pytest.raises(auth.AuthError, match="gesperrt"):
        auth.authenticate(db, "admin", PASSWORD, now=now)
    # … bis die Sperrzeit vorbei ist.
    later = now + timedelta(minutes=auth.LOCK_MINUTES + 1)
    assert auth.authenticate(db, "admin", PASSWORD, now=later).id == user.id


def test_anmeldungen_werden_protokolliert(db, user):
    with pytest.raises(auth.AuthError):
        auth.authenticate(db, "admin", "falsch-falsch-falsch")
    auth.complete_login(db, auth.authenticate(db, "admin", PASSWORD))
    db.commit()
    events = db.scalars(select(Event).where(Event.category == "anmeldung")).all()
    assert [e.success for e in events] == [False, True]
    # Das Passwort darf nirgends im Protokoll stehen.
    assert all(PASSWORD not in e.message for e in events)


def test_sitzung_anlegen_und_finden(db, user):
    new = auth.create_session(db, user, timedelta(hours=1))
    db.commit()
    found = auth.resolve_session(db, new.token)
    assert found is not None and found.user.username == "admin"
    # In der Datenbank steht nicht das Token selbst.
    assert new.token not in found.token_hash


def test_abgelaufene_sitzung_ist_ungueltig(db, user):
    new = auth.create_session(db, user, timedelta(hours=1))
    db.commit()
    assert auth.resolve_session(db, new.token, now=utcnow() + timedelta(hours=2)) is None


def test_unbekanntes_token(db, user):
    assert auth.resolve_session(db, "gibt-es-nicht") is None
    assert auth.resolve_session(db, None) is None


def test_neues_passwort_beendet_alle_sitzungen_und_hebt_sperre_auf(db, user):
    auth.create_session(db, user, timedelta(hours=1))
    user.locked_until = utcnow() + timedelta(hours=1)
    db.commit()
    auth.set_password(db, user, "noch-ein-langes-passwort", "Test")
    db.commit()
    assert db.scalars(select(LoginSession)).all() == []
    assert user.locked_until is None
    assert auth.authenticate(db, "admin", "noch-ein-langes-passwort").id == user.id


def test_csrf_vergleich():
    assert auth.csrf_matches("abc", "abc")
    assert not auth.csrf_matches("abc", "abd")
    assert not auth.csrf_matches("abc", "")
    assert not auth.csrf_matches("abc", None)
