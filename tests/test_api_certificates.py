"""Tests der Zertifikats-API (Anlegen, Ausstellen, Import, Download, Löschen)."""

import io
import zipfile

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from sqlalchemy import select

from certpilot.db.models import Certificate, Event
from certpilot.settings import get_settings
from certpilot.testing import make_test_bundle


@pytest.fixture
def dns_id(api, fake_lego) -> int:
    api.put("/api/settings", json={"values": {"acme_email": "admin@example.org", "acme_server": "staging",
                                              "renew_days_before": 30}})
    r = api.post("/api/dns", json={"module_id": "ovh", "name": "OVH", "values": {
        "endpoint": "ovh-eu", "application_key": "ak", "application_secret": "as", "consumer_key": "ck"}})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _create(api, dns_id, issue_now=True, domains="*.example.org\nexample.org"):
    return api.post("/api/certificates", json={"name": "Wildcard example.org", "domains": domains,
                                               "dns_instance_id": dns_id, "key_type": "ec256", "auto_renew": True,
                                               "issue_now": issue_now})


def test_leere_liste(api):
    assert api.get("/api/certificates").json() == []


def test_formularoptionen(api, dns_id):
    data = api.get("/api/certificates/options").json()
    assert data["dns_instances"] == [{"value": dns_id, "label": "OVH"}]
    assert data["key_types"][0]["value"] == "ec256" and data["acme_server"] == "staging"


def test_anlegen_und_sofort_ausstellen(api, dns_id, db):
    r = _create(api, dns_id)
    assert r.status_code == 201
    cert_id = r.json()["id"]
    data = api.get(f"/api/certificates/{cert_id}").json()
    assert data["current"]["origin"] == "acme-staging"
    assert data["current"]["names"] == ["*.example.org", "example.org"]
    assert data["current"]["days_left"] > 60 and len(data["versions"]) == 1
    assert data["dns_instance_name"] == "OVH" and not data["running"]
    assert "key_pem" not in str(data) and "PRIVATE KEY" not in str(data)
    cert = db.scalars(select(Certificate)).one()
    assert cert.folder == "wildcard-example-org"
    assert api.get("/api/overview").json()["certificates"][0]["name"] == "Wildcard example.org"


def test_anlegen_mit_fehlern(api, dns_id):
    r = _create(api, dns_id, domains="kein domainname")
    assert r.status_code == 400 and "kein gültiger Domainname" in r.json()["detail"]
    r = _create(api, 9999)
    assert r.status_code == 400 and "DNS-Zugang" in r.json()["detail"]


def test_erneut_ausstellen_und_bearbeiten(api, dns_id):
    cert_id = _create(api, dns_id, issue_now=False).json()["id"]
    assert api.get(f"/api/certificates/{cert_id}").json()["current"] is None
    api.post(f"/api/certificates/{cert_id}/issue")
    data = api.post(f"/api/certificates/{cert_id}/issue").json()
    assert len(data["versions"]) == 2

    r = api.put(f"/api/certificates/{cert_id}", json={"name": "Neu", "domains": "www.example.org",
                                                      "dns_instance_id": dns_id, "key_type": "rsa2048",
                                                      "auto_renew": False})
    data = r.json()
    assert data["name"] == "Neu" and data["key_type"] == "rsa2048" and not data["auto_renew"]
    assert data["renewal_reason"] == "Domains wurden geändert"


def test_download_formate(api, dns_id):
    data = _create(api, dns_id).json()
    url = f"/api/certificates/{data['id']}/versions/{data['current']['id']}/download"

    r = api.post(url, json={"format": "pem_fullchain"})
    assert r.headers["content-type"] == "application/zip"
    assert sorted(zipfile.ZipFile(io.BytesIO(r.content)).namelist()) == ["fullchain.pem", "privkey.pem"]

    r = api.post(url, json={"format": "pkcs12", "password": "pw"})
    assert "certificate.pfx" in r.headers["content-disposition"]
    key, cert, _ = pkcs12.load_key_and_certificates(r.content, b"pw")
    assert key is not None and cert is not None

    r = api.post(url, json={"format": "pkcs12"})
    assert r.status_code == 400 and "Passwort" in r.json()["detail"]
    assert api.post(url, json={"format": "gibtsnicht"}).status_code == 400

    actions = [e["action"] for e in api.get("/api/events").json()["events"]]
    assert "heruntergeladen" in actions


def test_import_und_neue_version(api, db):
    b = make_test_bundle(("intern.example.org",))
    files = {"cert_file": ("cert.pem", b.fullchain_pem), "key_file": ("key.pem", b.key_pem)}
    r = api.post("/api/certificates/import", data={"name": "Intern"}, files=files)
    assert r.status_code == 201, r.text
    data = r.json()
    assert data["source"] == "import" and data["domains"] == ["intern.example.org"]

    b2 = make_test_bundle(("intern.example.org",))
    pfx = pkcs12.serialize_key_and_certificates(b"x", b2.private_key(), b2.certificate(), b2.chain(),
                                                serialization.BestAvailableEncryption(b"pw"))
    r = api.post(f"/api/certificates/{data['id']}/import", data={"password": "pw"}, files={"pfx_file": ("c.pfx", pfx)})
    assert r.status_code == 200
    assert len(r.json()["versions"]) == 2 and r.json()["current"]["fingerprint_sha256"] == b2.fingerprint_sha256

    r = api.post("/api/certificates/import", data={"name": "Kaputt"},
                 files={"cert_file": ("c.pem", b.cert_pem), "key_file": ("k.pem", b2.key_pem)})
    assert r.status_code == 400 and "passt zu keinem" in r.json()["detail"]
    # Importierte Zertifikate werden nicht ausgestellt
    assert api.post(f"/api/certificates/{data['id']}/issue").status_code == 400


def test_loeschen(api, dns_id, db):
    cert_id = _create(api, dns_id).json()["id"]
    folder = get_settings().certs_dir / "wildcard-example-org"
    assert folder.exists()
    # DNS-Zugang ist in Benutzung
    r = api.delete(f"/api/dns/{dns_id}")
    assert r.status_code == 400 and "noch von diesen Zertifikaten verwendet" in r.json()["detail"]

    assert api.delete(f"/api/certificates/{cert_id}").status_code == 200
    assert not folder.exists()
    assert api.get(f"/api/certificates/{cert_id}").status_code == 404
    assert db.scalars(select(Event).where(Event.action == "geloescht", Event.category == "zertifikat")).one()


def test_csrf_pflicht(api):
    r = api.post("/api/certificates", json={"name": "x"}, headers={"X-CertPilot-Request": "0"})
    assert r.status_code == 403
