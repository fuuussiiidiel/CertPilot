"""Tests für die Ausstellung über lego (core/acme.py, core/issuing.py, core/jobs.py).

lego wird durch tests/fake_lego.py ersetzt, das die Dateien genauso ablegt.
"""

import json
import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from certpilot.core import acme, app_settings, instances, issuing, jobs
from certpilot.core.app_settings import AppSettings
from certpilot.core.certificates import CertificateError, unique_folder
from certpilot.db.models import Certificate, Event
from certpilot.modules.base import ModuleKind
from certpilot.modules.registry import get_registry
from certpilot.settings import get_settings


def _setup(db, email="admin@example.org", server="staging") -> Certificate:
    app_settings.save(db, AppSettings(acme_email=email, acme_server=server), "admin")
    ovh = get_registry().get(ModuleKind.DNS, "ovh")
    config = ovh.Config(endpoint="ovh-eu", application_key="ak", application_secret="as",
                              consumer_key="ck")
    dns = instances.save_instance(db, kind=ModuleKind.DNS, module_cls=ovh, name="OVH",
                                  config=config, username="admin")
    cert = Certificate(name="Wildcard", source="acme", domains=["*.example.org", "example.org"],
                       key_type="ec256", auto_renew=True, folder=unique_folder(db, "Wildcard"), dns_instance=dns)
    db.add(cert)
    db.commit()
    return cert


def _call(cert_id: int) -> dict:
    path = get_settings().data_dir / "lego" / "zertifikate" / str(cert_id) / "aufruf.json"
    return json.loads(path.read_text())


def test_ausstellung_erfolgreich(db, fake_lego, monkeypatch):
    monkeypatch.setenv("POSTGRES_PASSWORD", "darf-lego-nicht-sehen")
    cert = _setup(db)
    version = issuing.issue_certificate(db, cert, "admin", "test")
    assert version is not None, cert.last_error
    assert cert.last_error is None
    assert version.origin == "acme-staging" and version.names == ["*.example.org", "example.org"]
    assert version.chain_pem  # Zwischenzertifikat aus der .crt-Datei übernommen

    call = _call(cert.id)
    argv = call["argv"]
    assert argv[-1] == "run"
    assert argv[argv.index("--server") + 1] == app_settings.ACME_SERVERS["staging"]
    assert argv[argv.index("--email") + 1] == "admin@example.org"
    assert argv[argv.index("--dns") + 1] == "ovh"
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--domains"] == ["*.example.org", "example.org"]
    # Zugangsdaten nur als Umgebung, nie auf der Kommandozeile; Geheimnisse von CertPilot nie an lego
    assert call["env"]["OVH_CONSUMER_KEY"] == "ck" and "ck" not in argv
    assert "CERTPILOT_SECRET_KEY" not in call["env"] and "POSTGRES_PASSWORD" not in call["env"]

    event = db.scalars(select(Event).where(Event.category == "zertifikat")).one()
    assert event.success and "gültig bis" in event.message and event.details["anlass"] == "test"
    assert list((get_settings().logs_dir / "lego").glob("wildcard-*.log"))

    # Zweite Ausstellung: Konto wird geteilt, alte Ergebnisse werden vorher entfernt
    second = issuing.issue_certificate(db, cert, "admin", "test")
    assert second.fingerprint_sha256 != version.fingerprint_sha256
    workdir = get_settings().data_dir / "lego" / "zertifikate" / str(cert.id)
    assert (workdir / "accounts").is_symlink()
    assert (workdir / "accounts").resolve() == (get_settings().data_dir / "lego" / "accounts").resolve()
    for folder in (workdir, workdir.parent, workdir.parent.parent):
        assert folder.stat().st_mode & 0o077 == 0


def test_ausstellung_fehlgeschlagen(db, fake_lego, monkeypatch):
    monkeypatch.setenv("FAKE_LEGO_FAIL", "1")
    monkeypatch.setattr(acme, "PASSTHROUGH_ENV", acme.PASSTHROUGH_ENV + ("FAKE_LEGO_FAIL",))
    cert = _setup(db)
    assert issuing.issue_certificate(db, cert, None, "automatisch") is None
    db.refresh(cert)
    assert "Rückgabewert 1" in cert.last_error and "Incorrect TXT record" in cert.last_error
    assert cert.last_attempt_at is not None and cert.versions == []
    event = db.scalars(select(Event).where(Event.category == "zertifikat")).one()
    assert not event.success


def test_ohne_email_kein_aufruf(db, fake_lego):
    cert = _setup(db, email="")
    assert issuing.issue_certificate(db, cert, "admin", "test") is None
    assert "E-Mail-Adresse" in cert.last_error
    assert not (get_settings().data_dir / "lego").exists()


def test_lego_fehlt(db, monkeypatch):
    monkeypatch.setenv("CERTPILOT_LEGO_BINARY", "/gibt/es/nicht")
    get_settings.cache_clear()
    cert = _setup(db)
    assert issuing.issue_certificate(db, cert, "admin", "test") is None
    assert "nicht gefunden" in cert.last_error


def test_ergebnis_ohne_kette_nutzt_issuer_datei(tmp_path):
    from certpilot.testing import make_test_bundle

    b = make_test_bundle()
    out = tmp_path / "certificates"
    out.mkdir()
    (out / "_.example.org.crt").write_text(b.cert_pem)
    (out / "_.example.org.issuer.crt").write_text(b.chain_pem)
    (out / "_.example.org.key").write_text(b.key_pem)
    result = acme.read_result(tmp_path)
    assert result.fingerprint_sha256 == b.fingerprint_sha256 and result.chain_pem == b.chain_pem


def test_ergebnis_fehlt(tmp_path):
    with pytest.raises(CertificateError):
        acme.read_result(tmp_path)


def test_warteschlange_und_planer(engine, db, fake_lego):
    cert = _setup(db)
    runner = jobs.JobRunner(sessionmaker(bind=engine, expire_on_commit=False), synchronous=True)
    assert runner.check_due() == ["Ausstellung Wildcard", "Sicherung"]
    db.expire_all()
    cert = db.get(Certificate, cert.id)
    assert cert.current is not None and not runner.is_active(jobs.issue_key(cert.id))
    # Jetzt frisch: nichts mehr fällig
    assert runner.check_due() == []
    # Umstellung auf Produktion macht es wieder fällig
    app_settings.save(db, AppSettings(acme_email="admin@example.org", acme_server="production"), "admin")
    db.commit()
    assert runner.check_due() == ["Ausstellung Wildcard"]


def test_dns_zugang_in_benutzung_nicht_loeschbar(db):
    cert = _setup(db)
    with pytest.raises(instances.InstanceError, match="Wildcard"):
        instances.delete_instance(db, cert.dns_instance, "admin")


def test_dns_server_fuer_pruefung(db, fake_lego):
    cert = _setup(db)
    settings = app_settings.load(db)
    settings.dns_resolvers = "1.1.1.1, 9.9.9.9:53"
    app_settings.save(db, settings, "admin")
    db.commit()
    assert issuing.issue_certificate(db, cert, "admin", "test") is not None, cert.last_error
    argv = _call(cert.id)["argv"]
    assert [argv[i + 1] for i, a in enumerate(argv) if a == "--dns.resolvers"] == ["1.1.1.1", "9.9.9.9:53"]
    assert argv.index("--dns.resolvers") < argv.index("run")


def test_ohne_dns_server_kein_parameter(db, fake_lego):
    cert = _setup(db)
    assert issuing.issue_certificate(db, cert, "admin", "test") is not None
    assert "--dns.resolvers" not in _call(cert.id)["argv"]


@pytest.mark.parametrize("value, expected", [
    ("", ""),
    ("1.1.1.1,9.9.9.9", "1.1.1.1, 9.9.9.9"),
    (" 192.0.2.53:5353  dns.example.org ", "192.0.2.53:5353, dns.example.org"),
    ("2001:db8::53, [2001:db8::1]:53", "2001:db8::53, [2001:db8::1]:53"),
])
def test_dns_server_eingabe(value, expected):
    assert AppSettings(dns_resolvers=value).dns_resolvers == expected


@pytest.mark.parametrize("value", ["1.1.1.1;evil", "http://1.1.1.1", "-x"])
def test_dns_server_ungueltig(value):
    with pytest.raises(ValueError):
        AppSettings(dns_resolvers=value)


def test_zeitlimit_dns_mit_hinweis(db, fake_lego, monkeypatch):
    monkeypatch.setenv("FAKE_LEGO_FAIL", "propagation")
    monkeypatch.setattr(acme, "PASSTHROUGH_ENV", acme.PASSTHROUGH_ENV + ("FAKE_LEGO_FAIL",))
    cert = _setup(db)
    assert issuing.issue_certificate(db, cert, "admin", "test") is None
    db.refresh(cert)
    assert "Split-DNS" in cert.last_error and "DNS-Server für die Prüfung" in cert.last_error
    log = next((get_settings().logs_dir / "lego").glob("wildcard-*.log")).read_text()
    assert log.startswith("Befehl: ") and "time limit exceeded" in log and "Rückgabewert: 1" in log


def test_zeitlimit_beendet_lego(db, tmp_path, monkeypatch):
    slow = tmp_path / "lego"
    slow.write_text("#!/bin/sh\necho wartet\nexec sleep 30\n")
    slow.chmod(0o755)
    monkeypatch.setenv("CERTPILOT_LEGO_BINARY", str(slow))
    get_settings.cache_clear()
    monkeypatch.setattr(acme, "LEGO_TIMEOUT_SECONDS", 1)
    cert = _setup(db)
    assert issuing.issue_certificate(db, cert, "admin", "test") is None
    db.refresh(cert)
    assert "nicht geantwortet" in cert.last_error and "wartet" in cert.last_error
