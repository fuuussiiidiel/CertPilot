"""Rolle „Bediener“: keine eigenen Befehle auf Zielservern, kein Herunterladen privater Schlüssel."""

import pytest

from certpilot.api.fields import build_fields
from certpilot.core import auth, certificates, instances
from certpilot.db.models import Assignment, Certificate, ModuleInstance
from certpilot.modules.fields import admin_only_field_names
from certpilot.modules.registry import get_registry
from certpilot.modules.base import ModuleKind
from certpilot.testing import make_test_bundle

OTHER = "noch-ein-langes-passwort"
SSH = {"host": "server.example.org", "port": 22, "username": "certpilot"}


@pytest.fixture
def cert(db) -> Certificate:
    c = Certificate(name="Wildcard", source="import", domains=["*.example.org"], key_type="", auto_renew=False,
                    folder="wildcard")
    db.add(c)
    db.flush()
    certificates.add_version(db, c, make_test_bundle(), "import", instances.get_box())
    db.commit()
    return c


def as_operator(client, db):
    auth.create_user(db, "bediener", OTHER, "operator")
    db.commit()
    assert client.post("/api/auth/login", json={"username": "bediener", "password": OTHER}).status_code == 200


def test_befehlsfelder_sind_markiert():
    registry = get_registry()
    assert admin_only_field_names(registry.get(ModuleKind.TARGET, "linux_ssh").Assignment) == {
        "check_command", "reload_command"}
    for module_id in ("nginx", "apache"):
        assert admin_only_field_names(registry.get(ModuleKind.TARGET, module_id).Config) == {
            "configtest_command", "reload_command"}
    fields = {f.name: f for f in build_fields(registry.get(ModuleKind.TARGET, "nginx").Config)}
    assert fields["reload_command"].admin_only and not fields["host"].admin_only


def test_bediener_darf_keine_befehle_setzen(api, client, cert, db):
    # Administrator legt Ziele und eine Zuweisung mit eigenen Befehlen an.
    r = api.post("/api/targets", json={"module_id": "linux_ssh", "name": "Server", "values": SSH})
    ssh_id = r.json()["id"]
    r = api.post("/api/assignments", json={"certificate_id": cert.id, "target_id": ssh_id, "values": {
        "format": "pem_fullchain", "directory": "/etc/ssl/certpilot", "reload_command": "systemctl reload postfix"}})
    assert r.status_code == 201, r.text
    assignment_id = r.json()["id"]
    r = api.post("/api/targets", json={"module_id": "nginx", "name": "Web", "values": {
        **SSH, "reload_command": "systemctl reload nginx"}})
    nginx_id = r.json()["id"]

    as_operator(client, db)

    # Neue Zuweisung ohne Befehle: erlaubt. Mit Befehl: abgelehnt, Feld markiert.
    values = {"format": "pem_fullchain", "directory": "/etc/ssl/neu"}
    r = client.post("/api/assignments", json={"certificate_id": cert.id, "target_id": ssh_id, "values": values})
    assert r.status_code == 201, r.text
    r = client.post("/api/assignments", json={"certificate_id": cert.id, "target_id": ssh_id,
                                              "values": {**values, "check_command": "id"}})
    assert r.status_code == 422 and "Administratoren" in r.json()["fields"]["check_command"]

    # Bestehende Zuweisung: andere Felder ändern geht, der Befehl bleibt.
    old = {"format": "pem_fullchain", "directory": "/etc/ssl/certpilot", "reload_command": "systemctl reload postfix"}
    r = client.put(f"/api/assignments/{assignment_id}", json={"label": "Mail", "values": old})
    assert r.status_code == 200, r.text
    r = client.put(f"/api/assignments/{assignment_id}", json={"values": {**old, "reload_command": "rm -rf /"}})
    assert r.status_code == 422 and set(r.json()["fields"]) == {"reload_command"}
    r = client.put(f"/api/assignments/{assignment_id}", json={"values": {**old, "reload_command": ""}})
    assert r.status_code == 422  # auch Löschen ist eine Änderung
    assert db.get(Assignment, assignment_id).config["reload_command"] == "systemctl reload postfix"

    # Ziel: Adresse ändern geht, Befehle nicht; neues Ziel nur mit Standardbefehlen.
    web = {**SSH, "reload_command": "systemctl reload nginx"}
    assert client.put(f"/api/targets/{nginx_id}", json={"name": "Web", "values": {
        **web, "port": 2222}}).status_code == 200
    r = client.put(f"/api/targets/{nginx_id}", json={"name": "Web", "values": {**web, "configtest_command": "id"}})
    assert r.status_code == 422 and set(r.json()["fields"]) == {"configtest_command"}
    db.expire_all()
    assert db.get(ModuleInstance, nginx_id).config["configtest_command"] == "nginx -t"
    assert client.post("/api/targets", json={"module_id": "nginx", "name": "Web2", "values": SSH}).status_code == 201
    r = client.post("/api/targets", json={"module_id": "nginx", "name": "Web3", "values": {
        **SSH, "reload_command": "id"}})
    assert r.status_code == 422


def test_nur_administrator_laedt_schluessel_herunter(api, client, cert, db):
    url = f"/api/certificates/{cert.id}/versions/{cert.versions[0].id}/download"
    assert api.post(url, json={"format": "pem_fullchain"}).status_code == 200
    as_operator(client, db)
    r = client.post(url, json={"format": "pem_fullchain"})
    assert r.status_code == 403 and "Administrator" in r.json()["detail"]
    assert client.get(f"/api/certificates/{cert.id}").status_code == 200
