import os
import stat

from sqlalchemy import create_engine

from certpilot.core import status


def _fake_lego(tmp_path, output="lego version 4.35.2 linux/amd64", exit_code=0):
    """Erzeugt ein kleines Skript, das sich wie 'lego --version' verhält."""
    script = tmp_path / "lego"
    script.write_text(f"#!/bin/sh\necho '{output}'\nexit {exit_code}\n")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return str(script)


def test_lego_gefunden(tmp_path):
    result = status.check_lego(_fake_lego(tmp_path))
    assert result.ok
    assert "4.35.2" in result.detail


def test_lego_fehlt():
    result = status.check_lego("/gibt/es/nicht/lego")
    assert not result.ok
    assert "nicht gefunden" in result.detail


def test_lego_meldet_fehler(tmp_path):
    result = status.check_lego(_fake_lego(tmp_path, exit_code=1))
    assert not result.ok


def test_ordner_in_ordnung(tmp_path):
    d = tmp_path / "certs"
    d.mkdir(mode=0o700)
    assert status.check_directory("Ordner certs", d).ok


def test_ordner_fehlt(tmp_path):
    result = status.check_directory("Ordner certs", tmp_path / "fehlt")
    assert not result.ok
    assert "existiert nicht" in result.detail


def test_ordner_fuer_alle_lesbar_ist_fehler(tmp_path):
    d = tmp_path / "certs"
    d.mkdir()
    d.chmod(0o755)
    result = status.check_directory("Ordner certs", d)
    assert not result.ok
    assert "755" in result.detail


def test_hauptschluessel():
    assert not status.check_secret_key("").ok
    assert not status.check_secret_key(status.PLACEHOLDER).ok
    assert not status.check_secret_key("zu-kurz").ok
    assert status.check_secret_key("a" * 64).ok


def test_datenbank_nicht_erreichbar():
    # Port 1 auf localhost: hier läuft garantiert keine Datenbank.
    engine = create_engine(
        "postgresql+psycopg://u:p@127.0.0.1:1/x", connect_args={"connect_timeout": 1}
    )
    result = status.check_database(engine)
    assert not result.ok
    assert "Nicht erreichbar" in result.detail


def test_run_checks_liefert_alle_pruefungen(settings, tmp_path):
    settings.lego_binary = _fake_lego(tmp_path)
    engine = create_engine("postgresql+psycopg://u:p@127.0.0.1:1/x", connect_args={"connect_timeout": 1})
    names = [c.name for c in status.run_checks(settings, engine)]
    assert names == [
        "Datenbank",
        "Datenbankschema",
        "ACME-Client (lego)",
        "Hauptschlüssel",
        "HTTPS-Zertifikat",
        "Ordner data",
        "Ordner certs",
        "Ordner logs",
        "Ordner backups",
    ]


def test_ordner_mit_fremdem_eigentuemer_ist_fehler(tmp_path, monkeypatch):
    d = tmp_path / "certs"
    d.mkdir(mode=0o700)
    # So tun, als liefe die App unter einer anderen Benutzer-ID als der Eigentümer.
    monkeypatch.setattr(os, "getuid", lambda: d.stat().st_uid + 1)
    result = status.check_directory("Ordner certs", d)
    assert not result.ok
    assert "gehört Benutzer-ID" in result.detail


def test_schema_aktuell(engine):
    assert status.check_schema(engine).ok


def test_schema_fehlt(tmp_path):
    leer = create_engine(f"sqlite:///{tmp_path / 'leer.db'}")
    result = status.check_schema(leer)
    assert not result.ok
    assert "keine" in result.detail


def test_https_zertifikat_fehlt(tmp_path):
    assert not status.check_ui_certificate(tmp_path).ok


def test_https_zertifikat_vorhanden(tmp_path):
    from certpilot.core import ui_tls

    ui_tls.ensure_ui_certificate(tmp_path, ui_tls.parse_names(""))
    result = status.check_ui_certificate(tmp_path)
    assert result.ok
    assert "selbstsigniert" in result.detail and "SHA-256" in result.detail
