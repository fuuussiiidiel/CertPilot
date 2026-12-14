"""Tests der API: Anmeldung, Schutzmaßnahmen, Übersicht, Protokoll, Einstellungen, Hilfe, Module."""

from certpilot.core import app_settings, status
from certpilot.core.status import CheckResult
from certpilot.db.models import Event

PASSWORD = "ein-langes-passwort"


# --- Ohne Anmeldung ---

def test_health_ohne_anmeldung(client):
    for path in ("/health", "/api/health"):
        response = client.get(path)
        assert response.status_code == 200 and response.json() == {"status": "ok"}


def test_health_fehler_liefert_503_ohne_einzelheiten(client, monkeypatch):
    secret_detail = "OperationalError: connection to server at 192.0.2.5 failed: password authentication failed"
    monkeypatch.setattr(status, "run_default_checks", lambda: [CheckResult("Datenbank", False, secret_detail)])
    status.reset_cache()
    response = client.get("/health")
    assert response.status_code == 503 and response.json() == {"status": "fehler"}
    assert "192.0.2.5" not in response.text and "Datenbank" not in response.text


def test_health_prueft_nicht_bei_jedem_aufruf(client, monkeypatch):
    calls = []
    monkeypatch.setattr(status, "run_default_checks", lambda: calls.append(1) or [CheckResult("x", True, "")])
    status.reset_cache()
    for _ in range(20):
        assert client.get("/health").status_code == 200
    assert len(calls) == 1


def test_health_gleichzeitige_aufrufe_pruefen_einmal(monkeypatch):
    import threading
    import time

    calls = []

    def slow():
        calls.append(1)
        time.sleep(0.2)
        return [CheckResult("x", True, "")]

    monkeypatch.setattr(status, "run_default_checks", slow)
    status.reset_cache()
    threads = [threading.Thread(target=status.cached_checks) for _ in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(calls) == 1


def test_einzelheiten_nur_angemeldet(client, api):
    overview = api.get("/api/overview").json()
    assert overview["checks"][0]["name"] == "Datenbank"


def test_setup_status(client, db):
    assert client.get("/api/setup").json()["has_users"] is False


def test_api_verlangt_anmeldung(client):
    for path in ("/api/overview", "/api/events", "/api/certificates", "/api/targets", "/api/dns",
                 "/api/settings", "/api/modules", "/api/docs/README.md", "/api/auth/me"):
        assert client.get(path).status_code == 401, path


def test_unbekannte_api_pfade(api):
    assert api.get("/api/gibtsnicht").status_code == 404
    assert api.get("/api/gibtsnicht").json()["detail"] == "Nicht gefunden."


# --- Anmelden ---

def test_anmelden_setzt_sicheres_cookie(client, user):
    response = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
    assert response.status_code == 200 and response.json()["username"] == "admin"
    cookie = response.headers["set-cookie"]
    assert "certpilot_sitzung=" in cookie and "HttpOnly" in cookie and "SameSite=strict" in cookie
    assert "Secure" in cookie
    assert client.get("/api/auth/me").json()["username"] == "admin"


def test_falsches_passwort(client, user):
    response = client.post("/api/auth/login", json={"username": "admin", "password": "falsch-falsch-falsch"})
    assert response.status_code == 401
    assert "Benutzername oder Passwort ist falsch" in response.json()["detail"]


def test_csrf_header_pflicht(client, user):
    response = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                           headers={"X-CertPilot-Request": ""})
    assert response.status_code == 403
    # Fremder Origin wird abgelehnt, auch mit Header
    response = client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD},
                           headers={"Origin": "https://boese.example"})
    assert response.status_code == 403


def test_abmelden(api):
    assert api.post("/api/auth/logout").status_code == 204
    assert api.get("/api/auth/me").status_code == 401


def test_passwort_aendern(api):
    response = api.post("/api/auth/password", json={"current_password": PASSWORD,
                                                    "new_password": "das-neue-passwort",
                                                    "new_password_repeat": "das-neue-passwort"})
    assert response.status_code == 204
    # Alte Sitzung ist beendet, neues Passwort funktioniert.
    assert api.get("/api/auth/me").status_code == 401
    assert api.post("/api/auth/login", json={"username": "admin", "password": "das-neue-passwort"}).status_code == 200


def test_passwort_aendern_fehler(api):
    r = api.post("/api/auth/password", json={"current_password": "falsch-falsch-falsch",
                                             "new_password": "das-neue-passwort", "new_password_repeat": "das-neue-passwort"})
    assert r.status_code == 400 and "aktuelle Passwort ist falsch" in r.json()["detail"]
    r = api.post("/api/auth/password", json={"current_password": PASSWORD, "new_password": "kurz",
                                             "new_password_repeat": "kurz"})
    assert r.status_code == 400 and "mindestens" in r.json()["detail"]


# --- Übersicht, Protokoll, Module ---

def test_uebersicht(api):
    data = api.get("/api/overview").json()
    assert data["all_ok"] and data["checks"][0]["name"] == "Datenbank"
    assert data["steps"][0]["title"].startswith("E-Mail-Adresse") and not data["steps"][0]["done"]
    assert data["certificates"] == []


def test_protokoll_zeigt_anmeldungen(client, user):
    client.post("/api/auth/login", json={"username": "admin", "password": "falsch-falsch-falsch"})
    client.post("/api/auth/login", json={"username": "admin", "password": PASSWORD})
    messages = [e["message"] for e in client.get("/api/events").json()["events"]]
    assert "Angemeldet" in messages and "Falsches Passwort" in " ".join(messages)
    only = client.get("/api/events", params={"category": "anmeldung"}).json()["events"]
    assert {e["category"] for e in only} == {"anmeldung"}


def test_module_mit_feldern(api):
    data = api.get("/api/modules").json()
    dns = {m["id"]: m for m in data["dns"]}
    targets = {m["id"]: m for m in data["target"]}
    assert {"ionos", "ovh"} <= set(dns) and {"lokaler_export", "apache", "linux_ssh", "nginx"} <= set(targets)
    assert not any(m["id"].startswith("_") for m in data["dns"] + data["target"])  # keine Vorlagen
    fields = {f["name"]: f for f in dns["ovh"]["fields"]}
    assert fields["application_secret"]["input"] == "password" and fields["application_secret"]["secret"]
    assert {"value": "ovh-eu", "label": "OVH Europa (ovh-eu)"} in fields["endpoint"]["options"]
    assert targets["apache"]["uses_ssh"] and targets["apache"]["supports_rollback"]
    assert any(f["name"] == "format" for f in targets["apache"]["assignment_fields"])
    assert any(f["id"] == "pkcs12" for f in data["formats"])


def test_system(api):
    data = api.get("/api/system").json()
    assert data["database"] == "PostgreSQL 18" and data["modules"] >= 6


# --- Einstellungen ---

def test_standardwerte(db):
    s = app_settings.load(db)
    assert s.acme_email == "" and s.acme_server == "staging" and s.renew_days_before == 30


def test_einstellungen_speichern(api, db):
    data = api.get("/api/settings").json()
    assert data["ssh_key"]["line"].startswith("ssh-ed25519 ") and data["ssh_key"]["fingerprint"].startswith("SHA256:")
    r = api.put("/api/settings", json={"values": {"acme_email": "admin@example.org", "acme_server": "production",
                                                  "renew_days_before": "25"}})
    assert r.status_code == 200 and r.json()["changed"]
    db.expire_all()
    s = app_settings.load(db)
    assert (s.acme_email, s.acme_server, s.renew_days_before) == ("admin@example.org", "production", 25)
    assert db.query(Event).filter(Event.category == "einstellungen").count() == 1


def test_einstellungen_fehler_je_feld(api):
    r = api.put("/api/settings", json={"values": {"acme_email": "keine-mail", "acme_server": "staging",
                                                  "renew_days_before": 90}})
    assert r.status_code == 422
    fields = r.json()["fields"]
    assert "Keine gültige E-Mail-Adresse" in fields["acme_email"] and fields["renew_days_before"] == "Wert ist zu groß"


# --- Hilfe ---

def test_hilfe_zeigt_doku(api):
    data = api.get("/api/docs/dns/ovh.md").json()
    assert data["title"] == "DNS-Anbieter: OVHcloud"
    assert '<h1 id="dns-anbieter-ovhcloud">DNS-Anbieter: OVHcloud</h1>' in data["html"] and "<table>" in data["html"]


def test_hilfe_nur_markdown_aus_docs(api):
    assert api.get("/api/docs/../pyproject.toml").status_code == 404
    # Überschriften haben Anker, damit Links wie sicherung.md#… an die Stelle springen
    html = api.get("/api/docs/sicherung.md").json()["html"]
    assert 'id="sicherung-von-certpilot-einspielen"' in html and 'id="was-in-der-sicherung-steckt"' in html
    assert api.get("/api/docs/%2e%2e/README.md").status_code == 404
    assert api.get("/api/docs/gibtsnicht.md").status_code == 404


# --- Auslieferung der Oberfläche ---

def test_sicherheits_header(client):
    headers = client.get("/api/setup").headers
    assert "default-src 'self'" in headers["content-security-policy"]
    assert "script-src 'self';" in headers["content-security-policy"]
    assert headers["x-frame-options"] == "DENY" and headers["x-content-type-options"] == "nosniff"
    assert headers["cache-control"] == "no-store"
    assert "strict-transport-security" not in headers  # bewusst kein HSTS (selbstsigniert)


def test_oberflaeche_fuer_alle_seiten(tmp_path, monkeypatch):
    """Unbekannte Pfade liefern index.html (die React-App entscheidet), Dateien werden direkt geliefert."""
    import importlib

    from fastapi.testclient import TestClient

    from certpilot import main

    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<div id=root></div>")
    (tmp_path / "assets" / "app.js").write_text("console.log(1)")
    (tmp_path / "favicon.svg").write_text("<svg/>")
    monkeypatch.setenv("CERTPILOT_FRONTEND_DIR", str(tmp_path))
    try:
        app = importlib.reload(main).app
        c = TestClient(app, base_url="https://testserver")
        assert c.get("/zertifikate/5").text == "<div id=root></div>"
        assert c.get("/assets/app.js").text == "console.log(1)"
        assert c.get("/favicon.svg").text == "<svg/>"
        assert c.get("/../pyproject.toml").text == "<div id=root></div>"
        assert c.get("/api/nix").status_code == 404
    finally:
        monkeypatch.delenv("CERTPILOT_FRONTEND_DIR")
        importlib.reload(main)
