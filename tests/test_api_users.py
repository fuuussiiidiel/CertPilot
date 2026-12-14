"""Tests: Benutzerverwaltung, Rollen, Zwei-Faktor-Anmeldung."""

import time

from sqlalchemy import select

from certpilot.core import app_settings, auth, totp
from certpilot.core.instances import get_box
from certpilot.db.models import User

PASSWORD = "ein-langes-passwort"
OTHER = "noch-ein-langes-passwort"


def login(client, username="admin", password=PASSWORD):
    return client.post("/api/auth/login", json={"username": username, "password": password})


def make_user(db, name, role):
    auth.create_user(db, name, OTHER, role)
    db.commit()


def set_policy(db, policy):
    current = app_settings.load(db)
    app_settings.save(db, current.model_copy(update={"two_factor_policy": policy}), "test")
    db.commit()


def enroll(api) -> tuple[str, list[str]]:
    """Richtet 2FA für den angemeldeten Benutzer ein. Gibt Geheimnis und Wiederherstellungscodes zurück."""
    setup = api.post("/api/auth/2fa/setup").json()
    assert setup["uri"].startswith("otpauth://totp/CertPilot") and "<svg" in setup["qr_svg"]
    response = api.post("/api/auth/2fa/activate", json={"code": totp.totp(setup["secret"])})
    assert response.status_code == 200, response.text
    return setup["secret"], response.json()["recovery_codes"]


def next_code(secret: str) -> str:
    """Code des nächsten Zeitschritts (der aktuelle wurde schon verbraucht)."""
    return totp.totp(secret, at=time.time() + totp.PERIOD)


# --- TOTP ---

def test_totp_rfc6238_und_toleranz():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    assert totp.totp(secret, at=59, digits=8) == "94287082"
    assert totp.matching_step(secret, totp.totp(secret, at=1000), now=1000 + 30) is not None  # ±1 Schritt
    assert totp.matching_step(secret, totp.totp(secret, at=1000), now=1000 + 90) is None
    assert totp.matching_step(secret, "12 34") is None
    assert len(totp.random_secret()) == 32


# --- Zwei-Faktor-Anmeldung ---

def test_2fa_einrichten_und_anmelden(api, client, db):
    assert api.get("/api/auth/me").json()["two_factor"] is False
    secret, codes = enroll(api)
    assert len(codes) == 10 and api.get("/api/auth/me").json()["two_factor"] is True
    stored = db.get(User, 1)
    db.refresh(stored)
    assert secret not in (stored.totp_secret_enc or "") and get_box().decrypt(stored.totp_secret_enc) == secret

    api.post("/api/auth/logout")
    first = login(client).json()
    assert first == {"two_factor": True, "challenge": first["challenge"]}
    assert client.get("/api/auth/me").status_code == 401  # noch keine Sitzung
    wrong = client.post("/api/auth/login/2fa", json={"challenge": first["challenge"], "code": "000000"})
    assert wrong.status_code == 401
    ok = client.post("/api/auth/login/2fa", json={"challenge": first["challenge"], "code": next_code(secret)})
    assert ok.status_code == 200 and ok.json()["username"] == "admin"
    assert client.get("/api/auth/me").status_code == 200


def test_code_nur_einmal_und_wiederherstellungscode(api, client):
    secret, codes = enroll(api)
    api.post("/api/auth/logout")
    challenge = login(client).json()["challenge"]
    code = next_code(secret)
    assert client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": code}).status_code == 200
    client.post("/api/auth/logout")
    challenge = login(client).json()["challenge"]
    assert client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": code}).status_code == 401
    # Wiederherstellungscode: einmal gültig
    assert client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": codes[0]}).status_code == 200
    assert client.get("/api/auth/2fa").json()["recovery_left"] == 9
    client.post("/api/auth/logout")
    challenge = login(client).json()["challenge"]
    assert client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": codes[0]}).status_code == 401


def test_challenge_nach_fuenf_versuchen_ungueltig(api, client):
    secret, _ = enroll(api)
    api.post("/api/auth/logout")
    challenge = login(client).json()["challenge"]
    for _ in range(4):
        client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": "000000"})
    # fünfter Fehlversuch sperrt das Konto
    client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": "000000"})
    response = client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": next_code(secret)})
    assert response.status_code == 401


def test_2fa_abschalten_und_neue_codes(api):
    secret, _ = enroll(api)
    assert api.post("/api/auth/2fa/recovery-codes", json={"code": "000000"}).status_code == 400
    response = api.post("/api/auth/2fa/recovery-codes", json={"code": next_code(secret)})
    assert response.status_code == 200 and len(response.json()["recovery_codes"]) == 10
    assert api.post("/api/auth/2fa/disable", json={"password": "falsch"}).status_code == 400
    assert api.post("/api/auth/2fa/disable", json={"password": PASSWORD}).status_code == 204
    assert api.get("/api/auth/me").json()["two_factor"] is False


def test_pflicht_sperrt_alles_ausser_konto(api, db):
    set_policy(db, "all")
    response = api.get("/api/overview")
    assert response.status_code == 403 and response.headers["X-CertPilot-2FA"] == "setup-required"
    assert api.get("/api/auth/me").json()["two_factor_required"] is True
    assert api.post("/api/auth/2fa/disable", json={"password": PASSWORD}).status_code == 400
    enroll(api)
    assert api.get("/api/overview").status_code == 200


def test_pflicht_nur_fuer_administratoren(client, db, user):
    make_user(db, "leser", "viewer")
    set_policy(db, "admins")
    assert login(client, "leser", OTHER).status_code == 200
    assert client.get("/api/overview").status_code == 200
    client.post("/api/auth/logout")
    login(client)
    assert client.get("/api/overview").status_code == 403


# --- Rollen ---

def test_nur_lesen_darf_nichts_aendern(client, db, user):
    make_user(db, "leser", "viewer")
    login(client, "leser", OTHER)
    assert client.get("/api/certificates").status_code == 200
    response = client.post("/api/certificates", json={})
    assert response.status_code == 403 and "Nur lesen" in response.json()["detail"]
    # das eigene Konto geht trotzdem
    assert client.put("/api/auth/profile", json={"display_name": "Lea", "email": "lea@example.org"}).status_code == 200
    assert client.get("/api/users").status_code == 403


def test_bediener_ohne_einstellungen_und_benutzer(client, db, user):
    make_user(db, "bediener", "operator")
    login(client, "bediener", OTHER)
    assert client.get("/api/settings").status_code == 200
    assert client.put("/api/settings", json={"values": {}}).status_code == 403
    assert client.get("/api/users").status_code == 403
    assert client.post("/api/users", json={"username": "x"}).status_code == 403


# --- Benutzerverwaltung ---

def test_benutzer_anlegen_aendern_loeschen(api, client):
    response = api.post("/api/users", json={"username": "lea", "display_name": "Lea", "email": "lea@example.org",
                                            "role": "viewer", "password": OTHER})
    assert response.status_code == 201, response.text
    lea = response.json()
    assert lea["role_label"] == "Nur lesen" and lea["two_factor"] is False
    assert api.post("/api/users", json={"username": "lea", "password": OTHER}).status_code == 400
    assert api.post("/api/users", json={"username": "kurz", "password": "kurz"}).status_code == 400
    assert api.post("/api/users", json={"username": "x", "email": "kaputt", "password": OTHER}).status_code == 400

    response = api.put(f"/api/users/{lea['id']}", json={"display_name": "Lea L.", "email": "", "role": "operator",
                                                         "active": True})
    assert response.json()["role"] == "operator"
    names = [u["username"] for u in api.get("/api/users").json()["users"]]
    assert names == ["admin", "lea"]
    assert api.delete(f"/api/users/{lea['id']}").status_code == 204


def test_deaktivieren_beendet_sitzungen(api, client, db):
    make_user(db, "lea", "operator")
    from fastapi.testclient import TestClient

    from certpilot import main

    other = TestClient(main.app, base_url="https://testserver", headers={"X-CertPilot-Request": "1"})
    assert login(other, "lea", OTHER).status_code == 200
    lea_id = db.scalar(select(User.id).where(User.username == "lea"))
    api.put(f"/api/users/{lea_id}", json={"display_name": "", "email": "", "role": "operator", "active": False})
    assert other.get("/api/auth/me").status_code == 401
    response = login(other, "lea", OTHER)
    assert response.status_code == 401 and "deaktiviert" in response.json()["detail"]


def test_letzter_admin_bleibt(api, db):
    me_id = api.get("/api/users").json()["users"][0]["id"]
    assert api.put(f"/api/users/{me_id}", json={"role": "viewer", "active": True}).status_code == 400
    assert api.delete(f"/api/users/{me_id}").status_code == 400
    make_user(db, "zweiter", "admin")
    second = next(u for u in api.get("/api/users").json()["users"] if u["username"] == "zweiter")
    assert api.put(f"/api/users/{second['id']}", json={"role": "viewer", "active": True}).status_code == 200
    assert api.delete(f"/api/users/{second['id']}").status_code == 204


def test_admin_setzt_passwort_und_2fa_zurueck(api, client, db):
    make_user(db, "lea", "operator")
    lea_id = next(u["id"] for u in api.get("/api/users").json()["users"] if u["username"] == "lea")
    assert api.post(f"/api/users/{lea_id}/password", json={"password": "kurz"}).status_code == 400
    assert api.post(f"/api/users/{lea_id}/password", json={"password": "ganz-neues-passwort"}).status_code == 204
    user = db.get(User, lea_id)
    user.totp_enabled_at = user.created_at
    user.recovery_codes = ["x"]
    db.commit()
    assert api.post(f"/api/users/{lea_id}/reset-2fa").status_code == 204
    db.refresh(user)
    assert user.two_factor is False and user.recovery_codes == []
    assert api.post(f"/api/users/{lea_id}/unlock").status_code == 204


def test_migration_bestehender_benutzer_ist_admin(db, user):
    stored = db.scalar(select(User))
    assert stored.role == "admin" and stored.active is True


def test_anmeldungen_je_adresse_begrenzt(client):
    """S2: Nach 10 Versuchen in einer Minute antwortet die Anmeldung mit 429."""
    for _ in range(10):
        assert login(client, password="falsch-falsch-falsch").status_code == 401
    blocked = login(client)
    assert blocked.status_code == 429 and int(blocked.headers["Retry-After"]) >= 1
    assert "Zu viele Anmeldeversuche" in blocked.json()["detail"]


def test_gleichzeitige_passwortpruefungen_begrenzt(monkeypatch):
    import pytest

    from certpilot.core import login_limit

    monkeypatch.setattr(login_limit, "WAIT_FOR_SLOT", 0.05)
    held = [login_limit.password_slot() for _ in range(login_limit.MAX_CONCURRENT)]
    for slot in held:
        slot.__enter__()
    try:
        with pytest.raises(login_limit.TooManyAttempts):
            with login_limit.password_slot():
                pass
    finally:
        for slot in held:
            slot.__exit__(None, None, None)
    with login_limit.password_slot():
        pass
