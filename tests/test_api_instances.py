"""Tests der API für DNS-Zugänge und Ziele (Modulinstanzen)."""

from certpilot.db.models import Event, ModuleInstance
from certpilot.modules.base import Result
from certpilot.modules.dns.ovh.module import Module as OvhModule

OVH = {"endpoint": "ovh-eu", "application_key": "ak", "application_secret": "as-geheim", "consumer_key": "ck-geheim"}


def _create_ovh(api) -> int:
    r = api.post("/api/dns", json={"module_id": "ovh", "name": "OVH Konto", "values": OVH})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_anlegen_speichert_verschluesselt(api, db):
    inst_id = _create_ovh(api)
    inst = db.get(ModuleInstance, inst_id)
    assert inst.name == "OVH Konto" and inst.module_id == "ovh"
    assert inst.config["consumer_key"].startswith("v1:")
    data = api.get(f"/api/dns/{inst_id}").json()
    # Geheimnisse werden nie zurückgegeben, nur dass sie gespeichert sind
    assert "ck-geheim" not in str(data) and "v1:" not in str(data)
    fields = {f["name"]: f for f in data["fields"]}
    assert fields["consumer_key"]["has_stored_secret"] and not fields["consumer_key"]["required"]
    assert fields["application_key"]["value"] == "ak"
    assert data["module"]["docs"] == "dns/ovh.md" and data["ssh_key"] is None and data["assignments"] is None
    assert api.get("/api/dns").json()[0]["module_name"] == "OVHcloud"


def test_pflichtfelder(api):
    r = api.post("/api/dns", json={"module_id": "ovh", "name": "x", "values": {}})
    assert r.status_code == 422
    assert r.json()["fields"]["application_key"] in ("Pflichtfeld", "Darf nicht leer sein")


def test_name_pflicht_und_eindeutig(api):
    _create_ovh(api)
    r = api.post("/api/dns", json={"module_id": "ovh", "name": "OVH Konto", "values": OVH})
    assert r.status_code == 400 and "bereits" in r.json()["detail"]
    r = api.post("/api/dns", json={"module_id": "ovh", "name": " ", "values": OVH})
    assert r.status_code == 400 and "Name" in r.json()["detail"]


def test_bearbeiten_ohne_geheimnis_behaelt_es(api, db):
    inst_id = _create_ovh(api)
    r = api.put(f"/api/dns/{inst_id}", json={"name": "OVH neu", "values": {
        **OVH, "application_key": "neuer-ak", "application_secret": "", "consumer_key": ""}})
    assert r.status_code == 200 and r.json()["name"] == "OVH neu"
    db.expire_all()
    inst = db.get(ModuleInstance, inst_id)
    assert inst.config["application_key"] == "neuer-ak" and inst.config["consumer_key"].startswith("v1:")


def test_verbindung_testen(api, db, monkeypatch):
    monkeypatch.setattr(OvhModule, "test_connection",
                        lambda self: Result(True, "Alles gut", [f"key={self.config.application_key}"]))
    r = api.post(f"/api/dns/{_create_ovh(api)}/test").json()
    assert r == {"ok": True, "message": "Alles gut", "details": ["key=ak"]}
    assert db.query(Event).filter(Event.action == "verbindungstest").count() == 1


def test_verbindungstest_mit_modulfehler(api, monkeypatch):
    def boom(self):
        raise RuntimeError("kaputt")
    monkeypatch.setattr(OvhModule, "test_connection", boom)
    r = api.post(f"/api/dns/{_create_ovh(api)}/test")
    assert r.status_code == 200 and not r.json()["ok"] and "Fehler im Modul" in r.json()["message"]


def test_loeschen(api, db):
    assert api.delete(f"/api/dns/{_create_ovh(api)}").status_code == 200
    assert db.query(ModuleInstance).count() == 0


def test_unbekanntes_modul_und_unbekannte_instanz(api):
    assert api.post("/api/dns", json={"module_id": "gibtsnicht", "name": "x"}).status_code == 400
    assert api.post("/api/dns", json={"module_id": "lokaler_export", "name": "x"}).status_code == 400  # falsche Art
    assert api.get("/api/targets/999").status_code == 404


def test_ssh_ziel_zeigt_schluessel(api):
    r = api.post("/api/targets", json={"module_id": "apache", "name": "Web", "values": {"host": "web.example.org"}})
    data = r.json()  # fehlender Haken: Standard (mit sudo)
    assert data["ssh_key"]["line"].startswith("ssh-ed25519 ") and data["assignments"] == []
    assert data["ssh_key"] == api.get("/api/settings").json()["ssh_key"]
    r = api.post("/api/targets", json={"module_id": "lokaler_export", "name": "Export", "values": {"folder": "web"}})
    assert r.json()["ssh_key"] is None


def test_einrichtungsskript_vorschau(api):
    values = {"host": "server.example.org", "port": 22, "username": "certpilot", "use_sudo": True,
              "configtest_command": "apache2ctl configtest", "reload_command": "systemctl reload apache2"}
    r = api.post("/api/targets/setup-script", json={"module_id": "apache", "values": values})
    assert r.status_code == 200 and "sudoers" in r.json()["script"] and r.json()["problems"] == []

    r = api.post("/api/targets/setup-script", json={"module_id": "apache", "values": {**values, "use_sudo": False}})
    assert "sudoers" not in r.json()["script"] and "root" in r.json()["problems"][0]

    r = api.post("/api/targets/setup-script", json={"module_id": "apache", "values": {**values, "host": ""}})
    assert r.json()["script"] is None and r.json()["problems"]
    assert api.post("/api/targets/setup-script", json={"module_id": "lokaler_export", "values": {}}).json() == {
        "script": None, "problems": []}

    target = api.post("/api/targets", json={"module_id": "apache", "name": "A", "values": values}).json()
    r = api.post("/api/targets/setup-script", json={"module_id": "apache", "values": values, "instance_id": target["id"]})
    assert "sudoers" in r.json()["script"]
    r = api.put(f"/api/targets/{target['id']}", json={"name": "A", "values": {**values, "use_sudo": False}})
    assert r.status_code == 400 and "root" in r.json()["detail"]
