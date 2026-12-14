"""Tests der API für Zuweisungen und Verteilungen."""

import pytest
from sqlalchemy import select

from certpilot.core import certificates, instances
from certpilot.db.models import Assignment, Certificate, Deployment
from certpilot.settings import get_settings
from certpilot.testing import make_test_bundle


@pytest.fixture
def cert(db) -> Certificate:
    c = Certificate(name="Wildcard", source="import", domains=["*.example.org"], key_type="", auto_renew=False,
                    folder="wildcard")
    db.add(c)
    db.flush()
    certificates.add_version(db, c, make_test_bundle(), "import", instances.get_box())
    db.commit()
    return c


def _export_target(api) -> int:
    r = api.post("/api/targets", json={"module_id": "lokaler_export", "name": "Export", "values": {"folder": "web"}})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_zuweisung_anlegen_verteilen_loeschen(api, cert, db):
    target_id = _export_target(api)
    r = api.post("/api/assignments", json={"certificate_id": cert.id, "target_id": target_id, "label": "",
                                           "auto_deploy": True, "values": {"format": "pem_fullchain"}})
    assert r.status_code == 201, r.text
    a = r.json()
    assert not a["up_to_date"] and a["has_version"] and a["module"]["supports_dry_run"]
    assert api.get(f"/api/certificates/{cert.id}").json()["assignments"][0]["target_name"] == "Export"
    target = api.get(f"/api/targets/{target_id}").json()
    assert target["assignments"][0]["certificate_name"] == "Wildcard"
    assert api.get("/api/targets").json()[0]["assignment_count"] == 1

    api.post(f"/api/assignments/{a['id']}/dry-run")
    data = api.post(f"/api/assignments/{a['id']}/deploy").json()
    assert data["up_to_date"] and data["last_success"]
    assert [h["dry_run"] for h in data["history"]] == [False, True] and data["history"][0]["steps"]
    assert (get_settings().data_dir / "export" / "web" / "fullchain.pem").exists()
    assert len(db.scalars(select(Deployment)).all()) == 2

    assert a["module"]["supports_cleanup"]
    # Ohne remove_files bleiben die Dateien auf dem Ziel
    r = api.delete(f"/api/assignments/{a['id']}")
    assert r.status_code == 200 and r.json() == {"message": "", "details": []}
    assert db.scalars(select(Assignment)).all() == []
    assert (get_settings().data_dir / "export" / "web" / "fullchain.pem").exists()


def _deployed(api, cert, target_id) -> int:
    a = api.post("/api/assignments", json={"certificate_id": cert.id, "target_id": target_id,
                                           "values": {"format": "pem_fullchain"}}).json()
    assert api.post(f"/api/assignments/{a['id']}/deploy").json()["last_success"]
    return a["id"]


def test_zuweisung_loeschen_mit_dateien(api, cert, db):
    folder = get_settings().data_dir / "export" / "web"
    assignment_id = _deployed(api, cert, _export_target(api))
    (folder / "fremd.txt").write_text("bleibt")
    assert api.get(f"/api/certificates/{cert.id}").json()["assignments"][0]["can_cleanup"]

    r = api.delete(f"/api/assignments/{assignment_id}?remove_files=true")
    assert r.status_code == 200, r.text
    assert "bleibt bestehen" in r.json()["message"]
    assert sorted(p.name for p in folder.iterdir()) == ["fremd.txt"]
    event = api.get("/api/events?category=zuweisung").json()["events"][0]
    assert "auf dem Ziel" in event["message"]


def test_ziel_mit_zuweisungen_loeschen(api, cert, db):
    target_id = _export_target(api)
    _deployed(api, cert, target_id)
    folder = get_settings().data_dir / "export" / "web"
    r = api.delete(f"/api/targets/{target_id}?remove_files=true")
    assert r.status_code == 200, r.text
    assert "entfernt" in r.json()["message"] and not folder.exists()
    assert db.scalars(select(Assignment)).all() == []
    assert api.get("/api/targets").json() == []


def test_aufraeumen_fehlgeschlagen_loescht_nichts(api, cert, db, monkeypatch):
    from certpilot.modules.base import Result
    from certpilot.modules.targets.lokaler_export.module import Module

    target_id = _export_target(api)
    _deployed(api, cert, target_id)
    monkeypatch.setattr(Module, "cleanup", lambda self, bundle, a: Result(False, "Server antwortet nicht"))
    r = api.delete(f"/api/targets/{target_id}?remove_files=true")
    assert r.status_code == 400 and "Server antwortet nicht" in r.json()["detail"]
    assert "nichts gelöscht" in r.json()["detail"]
    assert len(db.scalars(select(Assignment)).all()) == 1
    r = api.delete(f"/api/certificates/{cert.id}?remove_files=true")
    assert r.status_code == 400 and db.get(Certificate, cert.id) is not None

    # Ohne Aufräumen geht es
    assert api.delete(f"/api/certificates/{cert.id}").status_code == 200
    assert db.scalars(select(Assignment)).all() == []


def test_zertifikat_loeschen_mit_dateien(api, cert, db):
    _deployed(api, cert, _export_target(api))
    r = api.delete(f"/api/certificates/{cert.id}?remove_files=true")
    assert r.status_code == 200, r.text
    assert not (get_settings().data_dir / "export" / "web").exists()


def test_zuweisung_mit_fehlern(api, cert):
    r = api.post("/api/targets", json={"module_id": "linux_ssh", "name": "Server",
                                       "values": {"host": "h", "port": 22, "username": "certpilot"}})
    target_id = r.json()["id"]
    r = api.post("/api/assignments", json={"certificate_id": cert.id, "target_id": target_id,
                                           "values": {"format": "pem_fullchain", "directory": "relativ"}})
    assert r.status_code == 400 and "absoluten Pfad" in r.json()["detail"]
    r = api.post("/api/assignments", json={"certificate_id": cert.id, "target_id": 999, "values": {}})
    assert r.status_code == 400 and "Ziel" in r.json()["detail"]


def test_aendern_mit_geheimnis(api, cert, db):
    target_id = _export_target(api)
    a = api.post("/api/assignments", json={"certificate_id": cert.id, "target_id": target_id, "values": {
        "format": "pkcs12", "pfx_password": "geheim"}}).json()
    fields = {f["name"]: f for f in a["fields"]}
    assert fields["pfx_password"]["value"] == "" and fields["pfx_password"]["has_stored_secret"]
    r = api.put(f"/api/assignments/{a['id']}", json={"label": "PFX", "auto_deploy": False,
                                                     "values": {"format": "pkcs12", "pfx_password": ""}})
    assert r.status_code == 200 and r.json()["label"] == "PFX" and not r.json()["auto_deploy"]
    stored = db.get(Assignment, a["id"]).config
    assert stored["pfx_password"].startswith("v1:")


def test_neue_ausstellung_verteilt_automatisch(api, db, fake_lego):
    api.put("/api/settings", json={"values": {"acme_email": "a@example.org", "acme_server": "staging",
                                              "renew_days_before": 30}})
    dns_id = api.post("/api/dns", json={"module_id": "ovh", "name": "OVH", "values": {
        "endpoint": "ovh-eu", "application_key": "a", "application_secret": "b", "consumer_key": "c"}}).json()["id"]
    cert_id = api.post("/api/certificates", json={"name": "LE", "domains": "www.example.org",
                                                  "dns_instance_id": dns_id}).json()["id"]
    target_id = _export_target(api)
    api.post("/api/assignments", json={"certificate_id": cert_id, "target_id": target_id,
                                       "values": {"format": "pem_fullchain"}})
    # Ohne Version kann nicht verteilt werden
    a_id = db.scalars(select(Assignment)).one().id
    assert api.post(f"/api/assignments/{a_id}/deploy").status_code == 400

    cert = api.post(f"/api/certificates/{cert_id}/issue").json()
    a = api.get(f"/api/assignments/{a_id}").json()
    assert a["deployed_version_id"] == cert["current"]["id"] and a["last_success"]
