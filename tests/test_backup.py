"""Tests: Sicherung und Wiederherstellung (core/backup.py, Planer, API, Kommandozeile)."""

import gzip
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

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
    assert document["format"] == "certpilot-sicherung" and document["schema_revision"] == "0009"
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


# --- Format 2: Dateien aus /data verschlüsselt (ACME-Kontoschlüssel, Vertrauen der Ziele) ---

def _acme_account() -> tuple[Path, bytes]:
    """Realistisches lego-Konto: Kontodaten und privater EC-Schlüssel wie von lego angelegt."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    base = get_settings().data_dir / "lego" / "accounts" / "acme-v02.api.letsencrypt.org" / "certs@example.org"
    (base / "keys").mkdir(parents=True)
    key = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    (base / "keys" / "certs@example.org.key").write_bytes(key)
    (base / "account.json").write_text('{"email": "certs@example.org", "registration": {"uri": "https://acme.example/1"}}')
    return base / "keys" / "certs@example.org.key", key


def _all_strings(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _all_strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from _all_strings(v)
    elif isinstance(value, str):
        yield value


def test_acme_kontoschluessel_nicht_im_klartext(db):
    import base64

    _setup(db)
    _, key = _acme_account()
    content = backup.create(db)
    raw = gzip.decompress(content)
    body = b"".join(key.splitlines()[1:-1])  # Base64-Inhalt der PEM-Datei
    assert key not in raw and body not in raw and b"PRIVATE KEY" not in raw
    for text in _all_strings(json.loads(raw)):
        for candidate in (text, text.split(":", 1)[-1]):
            try:
                decoded = base64.b64decode(candidate, validate=True)
            except ValueError:
                continue
            assert key not in decoded and b"PRIVATE KEY" not in decoded and body not in decoded
    document = backup.read(content)
    assert document["format_version"] >= 2 and "files" not in document
    assert all(v.startswith("v1:") for v in document["files_encrypted"].values())


def test_dateien_wiederherstellen_mit_richtigem_schluessel(engine, db):
    _setup(db)
    key_file, key = _acme_account()
    content = backup.create(db)
    key_file.unlink()
    db.close()
    backup.restore(engine, backup.read(content))
    assert key_file.read_bytes() == key
    assert oct(key_file.stat().st_mode & 0o777) == "0o600"


def test_falscher_schluessel_vor_jeder_aenderung_abgelehnt(engine, db, monkeypatch):
    _setup(db)
    key_file, key = _acme_account()
    content = backup.create(db)
    key_file.write_bytes(b"neuer Stand")
    db.close()
    monkeypatch.setenv("CERTPILOT_SECRET_KEY", "anderer-" + "k" * 60)
    get_settings.cache_clear()
    with pytest.raises(backup.BackupError, match="Hauptschlüssel"):
        backup.restore(engine, backup.read(content))
    # Nichts verändert: Datenbank und Dateien wie vorher
    with sessionmaker(bind=engine)() as fresh:
        assert fresh.scalars(select(Certificate)).one().name == "Wildcard"
    assert key_file.read_bytes() == b"neuer Stand"


def test_beschaedigte_datei_vor_jeder_aenderung_abgelehnt(engine, db):
    _setup(db)
    _acme_account()
    document = backup.read(backup.create(db))
    files = document["files_encrypted"]
    names = sorted(files)
    files[names[0]], files[names[1]] = files[names[1]], files[names[0]]  # Inhalte vertauscht
    _resign(document)  # Prüfsumme passend gemacht: hier geht es um die Bindung Pfad ↔ Inhalt
    problems = backup.check(document)
    assert problems and "beschädigt" in problems[0]
    db.close()
    with pytest.raises(backup.BackupError):
        backup.restore(engine, document)
    with sessionmaker(bind=engine)() as fresh:
        assert fresh.scalar(select(func.count()).select_from(Certificate)) == 1


def test_alte_sicherung_format_1_bleibt_einspielbar(engine, db):
    import base64

    _setup(db)
    document = backup.read(backup.create(db))
    del document["files_encrypted"]
    document["format_version"] = 1
    document["files"] = {
        "lego/accounts/acme/konto.json": base64.b64encode(b'{"alt": 1}').decode(),
        "../ausserhalb.txt": base64.b64encode(b"nein").decode(),
        "module/target/1/irgendwas.sh": base64.b64encode(b"nein").decode(),
    }
    assert backup.check(document) == []
    assert backup.notes(document) and "unverschlüsselt" in backup.notes(document)[0]
    db.close()
    backup.restore(engine, document)
    data = get_settings().data_dir
    assert (data / "lego" / "accounts" / "acme" / "konto.json").read_bytes() == b'{"alt": 1}'
    assert not (data.parent / "ausserhalb.txt").exists()
    assert not (data / "module" / "target" / "1" / "irgendwas.sh").exists()


def test_dateiauswahl_eng_begrenzt():
    assert backup.allowed_file("lego/accounts/acme/x/keys/a.key")
    assert backup.allowed_file("module/target/3/known_hosts")
    assert backup.allowed_file("module/target/3/tls_fingerprints.json")
    for bad in ("lego/certificates/a.key", "module/target/3/backups/a.pem", "module/target/x/known_hosts",
                "module/target/3/sub/known_hosts", "../module/target/3/known_hosts", "/etc/passwd",
                "lego/accounts/../../x"):
        assert not backup.allowed_file(bad), bad


def test_synology_vertrauen_ueberlebt_wiederherstellung(engine, db, tmp_path, monkeypatch):
    """Gelernter Fingerprint der NAS: nach Wiederherstellung in eine frische Ablage weiter bekannt."""
    from certpilot.modules.base import ModuleContext
    from certpilot.modules.targets.synology.dsm import DsmClient, DsmError
    from certpilot.modules.targets.synology.module import Module as Synology
    from certpilot.testing import make_test_bundle

    nas, other = make_test_bundle(("nas.example.org",)), make_test_bundle(("nas.example.org",))
    work_dir = get_settings().data_dir / "module" / "target" / "7"
    module = Synology(Synology.Config(host="127.0.0.1", password="x"), ModuleContext("NAS", work_dir))
    module.trust_fingerprint(nas.fingerprint_sha256)
    _setup(db)
    content = backup.create(db)
    db.close()

    # Frische Datenablage (z. B. neuer Server), dann einspielen
    fresh_data = tmp_path / "frisch"
    fresh_data.mkdir(mode=0o700)
    monkeypatch.setenv("CERTPILOT_DATA_DIR", str(fresh_data))
    get_settings.cache_clear()
    backup.restore(engine, backup.read(content))
    restored = Synology(module.config, ModuleContext("NAS", fresh_data / "module" / "target" / "7"))
    assert restored.trusted_fingerprints() == {nas.fingerprint_sha256}

    # Nur die Prüfung des NAS-Zertifikats ist hier gefragt, nicht die Anmeldung an der DSM-API.
    monkeypatch.setattr(DsmClient, "_login", lambda self, *args: None)
    for bundle, accepted in ((nas, True), (other, False)):
        folder = tmp_path / ("ok" if accepted else "fremd")
        folder.mkdir()
        server = _HoldingTlsServer(bundle, folder)
        try:
            client = DsmClient("127.0.0.1", server.port, "u", "p", trusted=restored.trusted_fingerprints())
            if accepted:
                client._connect().close()
                assert client.trust == "bekannter Fingerprint"
            else:
                with pytest.raises(DsmError, match="hat sich geändert"):
                    client._connect()
        finally:
            server.close()


class _HoldingTlsServer:
    """TLS-Server, der die Verbindung offen hält, bis der Client sie schließt (wie eine NAS)."""

    def __init__(self, bundle, folder):
        import socket
        import ssl
        import threading

        (folder / "c.pem").write_text(bundle.fullchain_pem)
        (folder / "k.pem").write_text(bundle.key_pem)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(folder / "c.pem", folder / "k.pem")
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()

        def serve():
            while not self._stop.is_set():
                try:
                    conn, _ = self._sock.accept()
                except OSError:
                    continue
                try:
                    conn.settimeout(2)
                    with context.wrap_socket(conn, server_side=True) as tls:
                        while tls.recv(1024):
                            pass
                except OSError:
                    pass

        self._thread = threading.Thread(target=serve, daemon=True)
        self._thread.start()

    def close(self):
        self._stop.set()
        self._thread.join(timeout=3)
        self._sock.close()


# --- Prüfbericht 2: Prüfsumme (Format 3), Einspielen in einer Transaktion, Vorab-Sicherung ---

def _resign(document: dict) -> None:
    from certpilot.core.instances import get_box

    document["mac"] = get_box().mac(backup._canonical(document))


def test_veraenderte_sicherung_wird_abgelehnt(engine, db):
    """S1: Eine eingeschmuggelte Benutzerzeile fällt an der Prüfsumme auf, bevor sich etwas ändert."""
    _setup(db)
    document = backup.read(backup.create(db))
    assert document["format_version"] == 3 and len(document["mac"]) == 64
    assert backup.check(document) == [] and backup.notes(document) == []
    evil = dict(document["tables"]["users"][0], id=999, username="eindringling", role="admin")
    document["tables"]["users"].append(evil)
    problems = backup.check(document)
    assert problems and "Prüfsumme" in problems[0]
    db.close()
    with pytest.raises(backup.BackupError, match="Prüfsumme"):
        backup.restore(engine, document)
    with sessionmaker(bind=engine)() as fresh:
        assert fresh.scalar(select(User).where(User.username == "eindringling")) is None
    assert backup.list_files() == []  # abgelehnt vor der Vorab-Sicherung


def test_fehlende_pruefsumme_bei_format_3_wird_abgelehnt(db):
    _setup(db)
    document = backup.read(backup.create(db))
    del document["mac"]
    assert "Prüfsumme" in backup.check(document)[0]


def test_format_2_ohne_pruefsumme_bleibt_einspielbar_mit_hinweis(engine, db):
    _setup(db)
    document = backup.read(backup.create(db))
    del document["mac"]
    document["format_version"] = 2
    assert backup.check(document) == []
    assert any("keine Prüfsumme" in note for note in backup.notes(document))
    db.close()
    assert backup.restore(engine, document).startswith("1 Zertifikat(e)")


def test_unlesbarer_verschluesselter_wert_wird_vorher_erkannt(engine, db):
    """B3: Jeder verschlüsselte Tabellenwert wird vor dem Löschen probeweise entschlüsselt."""
    from certpilot.core.crypto import SecretBox

    _setup(db)
    document = backup.read(backup.create(db))
    version = document["tables"]["certificate_versions"][0]
    version["key_pem_encrypted"] = SecretBox("ganz-anderer-" + "k" * 50).encrypt("x")
    _resign(document)
    problems = backup.check(document)
    assert problems and "certificate_versions" in problems[0]
    db.close()
    with pytest.raises(backup.BackupError):
        backup.restore(engine, document)
    with sessionmaker(bind=engine)() as fresh:
        assert fresh.scalar(select(func.count()).select_from(Certificate)) == 1


def test_vorab_sicherung_vor_dem_einspielen(engine, db):
    _setup(db)
    content = backup.create(db)
    auth.create_user(db, "nachher", "ein-langes-passwort")
    db.commit()
    db.close()
    result = backup.restore(engine, backup.read(content))
    assert "vorheriger Stand gesichert als certpilot-vor-einspielen-" in result
    saved = [f for f in backup.list_files() if f.name.startswith("certpilot-vor-einspielen-")]
    assert len(saved) == 1 and not saved[0].automatic
    before = backup.read(backup.path_of(saved[0].name).read_bytes())
    assert "nachher" in [u["username"] for u in before["tables"]["users"]]
    assert backup.prune(0) == []  # wird nicht automatisch aufgeräumt


def test_vorab_sicherung_scheitert_dann_nichts_eingespielt(engine, db, tmp_path, monkeypatch):
    _setup(db)
    content = backup.create(db)
    db.execute(Certificate.__table__.delete())
    db.commit()
    db.close()
    monkeypatch.setattr(backup, "backups_dir", lambda: tmp_path / "gibt-es-nicht")
    with pytest.raises(backup.BackupError, match="vorher nicht gesichert"):
        backup.restore(engine, backup.read(content))
    with sessionmaker(bind=engine)() as fresh:
        assert fresh.scalar(select(func.count()).select_from(Certificate)) == 0


def test_dateinamen_sind_eindeutig(db):
    """B4: Zwei Sicherungen in derselben Sekunde überschreiben sich nicht."""
    _setup(db)
    names = {backup.save(db).name for _ in range(3)}
    assert len(names) == 3
    listed = [f.name for f in backup.list_files()]
    assert sorted(listed) == sorted(names)
    for name in names:
        backup.read(backup.path_of(name).read_bytes())


@pytest.mark.skipif(
    not os.environ.get("CERTPILOT_TEST_DATABASE_URL"),
    reason="CERTPILOT_TEST_DATABASE_URL nicht gesetzt (leere PostgreSQL-Testdatenbank)",
)
def test_einspielen_ist_eine_transaktion_postgresql(monkeypatch):
    """B3: Scheitert ein Schritt mittendrin, ist die Datenbank wie vorher (PostgreSQL rollt auch DDL zurück)."""
    from sqlalchemy import create_engine

    from certpilot.db.migrate import upgrade_to_head

    engine = create_engine(os.environ["CERTPILOT_TEST_DATABASE_URL"])
    backup._drop_everything(engine)
    upgrade_to_head(engine)
    try:
        with sessionmaker(bind=engine, expire_on_commit=False)() as db:
            _setup(db)
            content = backup.create(db)
            auth.create_user(db, "bleibt", "ein-langes-passwort")
            db.commit()

        def broken(connection, meta):
            raise RuntimeError("Abbruch mitten im Einspielen")

        monkeypatch.setattr(backup, "_reset_sequences", broken)
        with pytest.raises(backup.BackupError, match="zurückgesetzt"):
            backup.restore(engine, backup.read(content))
        with sessionmaker(bind=engine)() as db:
            assert db.scalar(select(User).where(User.username == "bleibt")) is not None
            assert db.scalar(select(func.count()).select_from(Certificate)) == 1
        assert backup.schema_is_current(engine)
    finally:
        backup._drop_everything(engine)
        engine.dispose()
