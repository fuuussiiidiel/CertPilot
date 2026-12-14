"""Tests für den Verteilungsablauf (core/deploy.py, core/assignments.py, Warteschlange)."""

import pytest
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from certpilot.core import assignments, certificates, deploy, instances, jobs, ssh_keys
from certpilot.core.instances import InstanceError
from certpilot.db.models import Assignment, Certificate, Event
from certpilot.modules.base import ModuleKind
from certpilot.modules.common.ssh_target import SshTargetBase
from certpilot.modules.registry import get_registry
from certpilot.settings import get_settings
from certpilot.testing import LocalHost, make_test_bundle


def _target(db, module_id, name, **config):
    cls = get_registry().get(ModuleKind.TARGET, module_id)
    return instances.save_instance(db, kind=ModuleKind.TARGET, module_cls=cls, name=name,
                                   config=cls.Config(**config), username="admin")


def _cert(db, with_version=True) -> Certificate:
    cert = Certificate(name="Wildcard", source="import", domains=["*.example.org"], key_type="", auto_renew=False,
                       folder=certificates.unique_folder(db, "Wildcard"))
    db.add(cert)
    db.flush()
    if with_version:
        certificates.add_version(db, cert, make_test_bundle(), "import", instances.get_box())
    db.commit()
    return cert


def _assign(db, cert, target, **values) -> Assignment:
    cls = assignments.target_class(target)
    a = assignments.save(db, certificate=cert, target=target, label="", config=cls.Assignment(**values),
                         auto_deploy=True, username="admin")
    db.commit()
    return a


@pytest.fixture
def local(monkeypatch):
    host = LocalHost()
    monkeypatch.setattr(SshTargetBase, "connect", lambda self, learn_host_key=False: host)
    return host


def test_verteilung_lokaler_export(db):
    cert = _cert(db)
    a = _assign(db, cert, _target(db, "lokaler_export", "Export", folder="web"), format="pem_fullchain")
    assert assignments.pending(db) == [a]
    d = deploy.run_deployment(db, a, "admin", "test")
    assert d.success and not d.rolled_back and a.deployed_version_id == cert.current.id
    assert (get_settings().data_dir / "export" / "web" / "fullchain.pem").exists()
    assert assignments.pending(db) == []
    event = db.scalars(select(Event).where(Event.category == "verteilung")).one()
    assert event.success and "Wildcard" in event.message


def test_ruecksprung_bei_fehlgeschlagenem_befehl(db, local, tmp_path):
    target_dir = tmp_path / "ssl"
    target_dir.mkdir()
    (target_dir / "fullchain.pem").write_text("ALT")
    cert = _cert(db)
    t = _target(db, "linux_ssh", "Server", host="server.example.org", use_sudo=False)
    # Neuladen scheitert beim ersten Mal (mit neuem Zertifikat), klappt beim Rücksprung
    marker = tmp_path / "schon-gescheitert"
    a = _assign(db, cert, t, directory=str(target_dir),
                reload_command=f"test -f {marker} || {{ touch {marker}; exit 3; }}")
    d = deploy.run_deployment(db, a, "admin", "test")
    assert not d.success and d.rolled_back
    assert "Vorheriger Stand wurde wiederhergestellt" in d.message
    assert (target_dir / "fullchain.pem").read_text() == "ALT"
    assert any("Rücksprung" in s for s in d.steps)
    assert a.last_success is False and a.deployed_version_id is None


def test_ruecksprung_bei_fehlgeschlagener_pruefung(db, local, tmp_path):
    target_dir = tmp_path / "ssl"
    target_dir.mkdir()
    cert = _cert(db)
    t = _target(db, "linux_ssh", "Server", host="server.example.org", use_sudo=False)
    a = _assign(db, cert, t, directory=str(target_dir), verify_host="127.0.0.1", verify_port=1)
    import certpilot.modules.common.ssh_target as st

    # Wiederholungen der TLS-Prüfung abkürzen

    original = st.check_served_certificate
    st.check_served_certificate = lambda *a, **k: original(*a, **{**k, "attempts": 1})
    try:
        d = deploy.run_deployment(db, a, "admin", "test")
    finally:
        st.check_served_certificate = original
    assert not d.success and d.rolled_back and "keine TLS-Verbindung" in d.message
    assert list(target_dir.iterdir()) == []  # neue Dateien wieder entfernt


def test_trockenlauf_aendert_stand_nicht(db, local, tmp_path):
    target_dir = tmp_path / "ssl"
    target_dir.mkdir()
    cert = _cert(db)
    a = _assign(db, cert, _target(db, "linux_ssh", "Server", host="h", use_sudo=False), directory=str(target_dir))
    d = deploy.run_deployment(db, a, "admin", "test", dry_run=True)
    assert d.success and d.dry_run and a.last_attempt_at is None and a.deployed_version_id is None


def test_modulfehler_wird_abgefangen(db, monkeypatch):
    cert = _cert(db)
    a = _assign(db, cert, _target(db, "lokaler_export", "Export", folder="web"), format="pem_fullchain")

    def kaputt(*args, **kwargs):
        raise RuntimeError("Absturz")

    monkeypatch.setattr(get_registry().get(ModuleKind.TARGET, "lokaler_export"), "deploy", kaputt)
    d = deploy.run_deployment(db, a, None, "test")
    assert not d.success and "RuntimeError: Absturz" in d.message


def test_ohne_version(db):
    cert = _cert(db, with_version=False)
    a = _assign(db, cert, _target(db, "lokaler_export", "Export", folder="web"), format="pem_fullchain")
    d = deploy.run_deployment(db, a, None, "test")
    assert not d.success and "noch keine Version" in d.message


def test_ungueltige_zuweisung_wird_abgelehnt(db):
    cert = _cert(db)
    t = _target(db, "linux_ssh", "Server", host="h", use_sudo=False)
    with pytest.raises(InstanceError, match="absoluten Pfad"):
        _assign(db, cert, t, directory="relativ")


def test_ziel_wird_mit_zuweisungen_geloescht(db):
    cert = _cert(db)
    t = _target(db, "lokaler_export", "Export", folder="web")
    a = _assign(db, cert, t, format="pem_fullchain")
    deploy.run_deployment(db, a, None, "test")
    folder = get_settings().data_dir / "export" / "web"
    removed = assignments.cleanup_all(db, [a])
    assert removed[a.id].ok and not folder.exists()
    instances.delete_instance(db, t, "admin", removed=removed)
    db.commit()
    assert assignments.for_target(db, t.id) == []


def test_aenderung_der_zuweisung_erzwingt_neue_verteilung(db):
    cert = _cert(db)
    t = _target(db, "lokaler_export", "Export", folder="web")
    a = _assign(db, cert, t, format="pem_fullchain")
    deploy.run_deployment(db, a, None, "test")
    assert assignments.pending(db) == []
    cls = assignments.target_class(t)
    assignments.save(db, certificate=cert, target=t, label="", config=cls.Assignment(format="der"),
                     auto_deploy=True, username="admin", assignment=a)
    db.commit()
    assert assignments.pending(db) == [a]


def test_planer_verteilt_neue_versionen(engine, db):
    cert = _cert(db)
    t = _target(db, "lokaler_export", "Export", folder="web")
    a = _assign(db, cert, t, format="pem_fullchain")
    runner = jobs.JobRunner(sessionmaker(bind=engine, expire_on_commit=False), synchronous=True)
    assert runner.check_due() == ["Verteilung Wildcard → Export", "Sicherung"]
    assert runner.check_due() == []
    certificates.add_version(db, cert, make_test_bundle(), "import", instances.get_box())
    db.commit()
    assert runner.check_due() == ["Verteilung Wildcard → Export"]
    db.expire_all()
    assert db.get(Assignment, a.id).deployed_version_id == cert.current.id


def test_nach_fehler_wartezeit(db):
    cert = _cert(db)
    t = _target(db, "lokaler_export", "Export", folder="web")
    a = _assign(db, cert, t, format="pem_fullchain")
    from datetime import datetime, timezone

    a.last_success, a.last_attempt_at = False, datetime.now(timezone.utc)
    db.commit()
    assert deploy.due_assignments(db) == []
    assert deploy.due_assignments(db, datetime.now(timezone.utc) + deploy.RETRY_AFTER) == [a]


def test_ssh_schluessel(db):
    box = instances.get_box()
    pem = ssh_keys.private_key_pem(db, box)
    assert "OPENSSH PRIVATE KEY" in pem
    assert ssh_keys.private_key_pem(db, box) == pem  # wird nur einmal erzeugt
    info = ssh_keys.public_info(db, box)
    assert info["line"].startswith("ssh-ed25519 ") and info["line"].endswith(" certpilot")
    assert info["fingerprint"].startswith("SHA256:")
    from certpilot.db.models import AppSetting

    stored = db.get(AppSetting, ssh_keys.PRIVATE_KEY_SETTING).value
    assert stored.startswith("v1:") and "PRIVATE" not in stored


def test_zielaenderung_verteilt_neu_passwort_allein_nicht(db):
    """B6: Neuer Host/Port → alle Zuweisungen neu verteilen; nur ein neues Passwort → nicht."""
    cls = get_registry().get(ModuleKind.TARGET, "synology")
    target = _target(db, "synology", "NAS", host="nas.example.org", username="certpilot", password="alt")
    cert = _cert(db)
    a = _assign(db, cert, target)
    a.deployed_version_id = cert.current.id
    db.commit()

    def change(**config):
        instances.save_instance(db, kind=ModuleKind.TARGET, module_cls=cls, name="NAS",
                                config=cls.Config(username="certpilot", **config), username="admin",
                                instance=target)
        db.commit()

    change(host="nas.example.org", password="neu")
    assert db.get(Assignment, a.id).deployed_version_id == cert.current.id
    change(host="nas.example.org", port=5002, password="neu")
    assert db.get(Assignment, a.id).deployed_version_id is None
    assert assignments.pending(db) == [a]
    event = db.scalars(select(Event).where(Event.action == "geaendert").order_by(Event.id.desc())).first()
    assert "neu verteilt" in event.message
