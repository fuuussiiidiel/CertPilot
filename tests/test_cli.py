import pytest
from sqlalchemy.orm import sessionmaker

from certpilot import cli
from certpilot.core import auth


@pytest.fixture
def cli_db(engine, monkeypatch):
    """Lässt die Kommandozeile die Test-Datenbank benutzen."""
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr("certpilot.db.session.get_sessionmaker", lambda: factory)
    return factory


def _passwords(monkeypatch, *answers):
    it = iter(answers)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": next(it))


def test_benutzer_anlegen(cli_db, monkeypatch, capsys):
    _passwords(monkeypatch, "ein-langes-passwort", "ein-langes-passwort")
    cli.main(["benutzer-anlegen", "admin"])
    assert "angelegt" in capsys.readouterr().out
    with cli_db() as db:
        assert auth.get_user(db, "admin") is not None


def test_benutzer_anlegen_passwoerter_ungleich(cli_db, monkeypatch):
    _passwords(monkeypatch, "ein-langes-passwort", "anderes-passwort!")
    with pytest.raises(SystemExit):
        cli.main(["benutzer-anlegen", "admin"])


def test_passwort_setzen(cli_db, monkeypatch):
    with cli_db() as db:
        auth.create_user(db, "admin", "ein-langes-passwort")
        db.commit()
    _passwords(monkeypatch, "zweites-langes-passwort", "zweites-langes-passwort")
    cli.main(["passwort-setzen", "admin"])
    with cli_db() as db:
        assert auth.authenticate(db, "admin", "zweites-langes-passwort")


def test_passwort_setzen_unbekannter_benutzer(cli_db, monkeypatch):
    with pytest.raises(SystemExit):
        cli.main(["passwort-setzen", "niemand"])


def test_2fa_zuruecksetzen(cli_db, capsys):
    from certpilot.db.base import utcnow

    with cli_db() as db:
        user = auth.create_user(db, "admin", "ein-langes-passwort")
        user.totp_enabled_at = utcnow()
        db.commit()
    cli.main(["2fa-zuruecksetzen", "admin"])
    assert "entfernt" in capsys.readouterr().out
    with cli_db() as db:
        assert auth.get_user(db, "admin").two_factor is False
    with pytest.raises(SystemExit):
        cli.main(["2fa-zuruecksetzen", "niemand"])


def test_benutzer_liste(cli_db, monkeypatch, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["benutzer-liste"])
    assert exc.value.code == 3
    assert "Noch kein Benutzer" in capsys.readouterr().out
    _passwords(monkeypatch, "ein-langes-passwort", "ein-langes-passwort")
    cli.main(["benutzer-anlegen", "admin"])
    capsys.readouterr()
    cli.main(["benutzer-liste"])
    out = capsys.readouterr().out
    assert "admin" in out and "aktiv" in out and "ohne 2FA" in out
