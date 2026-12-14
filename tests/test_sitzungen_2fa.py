"""Tests: Sitzungen und Zwei-Faktor-Anmeldung (Widerruf, Einmalverwendung, gleichzeitige Anfragen).

Die Tests zur Gleichzeitigkeit laufen gegen SQLite (veralteter Lesestand in
zwei Datenbanksitzungen) und mit echten Threads gegen PostgreSQL, wenn
CERTPILOT_TEST_DATABASE_URL gesetzt ist.
"""

import os
import threading
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from certpilot import cli, main
from certpilot.core import auth, totp, twofactor
from certpilot.core.instances import get_box
from certpilot.db.models import AuthChallenge, User
from tests.test_api_users import OTHER, PASSWORD, enroll, login, next_code, set_policy

PG_URL = os.environ.get("CERTPILOT_TEST_DATABASE_URL")
needs_pg = pytest.mark.skipif(not PG_URL, reason="CERTPILOT_TEST_DATABASE_URL nicht gesetzt (PostgreSQL)")


def second_client() -> TestClient:
    """Zweiter Browser (eigene Cookies) gegen dieselbe Anwendung und Datenbank."""
    return TestClient(main.app, base_url="https://testserver", headers={"X-CertPilot-Request": "1"})


# --- Befund 1: alte Sitzungen nach Einrichtung der Zwei-Faktor-Anmeldung ---

def test_einrichtung_beendet_andere_sitzungen(api, user):
    other = second_client()
    assert login(other).status_code == 200
    assert other.get("/api/certificates").status_code == 200

    enroll(api)  # im ersten Browser eingerichtet

    # Die alte, nur mit Passwort entstandene Sitzung gilt nicht mehr, auch nicht für das eigene Konto.
    assert other.get("/api/certificates").status_code == 401
    assert other.get("/api/auth/me").status_code == 401
    # Die Sitzung, in der eingerichtet wurde, ist erneuert und gilt weiter.
    assert api.get("/api/certificates").status_code == 200
    assert api.get("/api/auth/me").json()["two_factor"] is True


def test_pflicht_alte_sitzung_bleibt_gesperrt(api, user, db):
    other = second_client()
    assert login(other).status_code == 200
    set_policy(db, "all")
    assert other.get("/api/certificates").status_code == 403  # Einrichtung verlangt
    enroll(api)
    # Vorher: Zugriff wieder offen. Jetzt: abgemeldet.
    assert other.get("/api/certificates").status_code == 401
    assert api.get("/api/certificates").status_code == 200


def test_sitzung_ohne_zweiten_faktor_gilt_nicht(db, user):
    """Auch eine Sitzung aus der Zeit vor dem Update (second_factor=False) gilt für 2FA-Benutzer nicht."""
    account = auth.get_user(db, "admin")
    twofactor.start_enrollment(account, get_box())
    secret = get_box().decrypt(account.totp_pending_enc)
    assert twofactor.activate(db, account, get_box(), totp.totp(secret))
    from datetime import timedelta

    plain = auth.create_session(db, account, timedelta(hours=1))
    strong = auth.create_session(db, account, timedelta(hours=1), second_factor=True)
    db.commit()
    assert auth.resolve_session(db, plain.token) is None
    assert auth.resolve_session(db, strong.token) is not None


def test_anmeldung_mit_code_ergibt_starke_sitzung(api, client, db):
    secret, _ = enroll(api)
    api.post("/api/auth/logout")
    challenge = login(client).json()["challenge"]
    assert client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": next_code(secret)}).status_code == 200
    assert client.get("/api/certificates").status_code == 200


# --- Befund 4: begonnene Anmeldungen bei Passwortwechsel usw. verwerfen ---

def _open_challenge(client, name: str, password: str) -> str:
    client.cookies.clear()
    body = login(client, name, password).json()
    assert body.get("two_factor") is True
    return body["challenge"]


@pytest.mark.parametrize("action", ["eigenes_passwort", "admin_passwort", "deaktivieren", "admin_2fa",
                                    "cli_passwort", "cli_2fa"])
def test_passwortwechsel_verwirft_offene_challenges(client, engine, db, user, action, monkeypatch):
    auth.create_user(db, "max", OTHER, "operator")
    db.commit()
    max_client = second_client()
    assert login(max_client, "max", OTHER).status_code == 200
    secret, _ = enroll(max_client)
    challenge = _open_challenge(max_client, "max", OTHER)  # Angreifer hat das (alte) Passwort und beginnt eine Anmeldung

    assert login(client).status_code == 200  # Administrator
    max_id = auth.get_user(db, "max").id
    if action == "eigenes_passwort":
        # Der Benutzer selbst ändert sein Passwort (in einer anderen, gültigen Sitzung).
        own = second_client()
        start = login(own, "max", OTHER).json()["challenge"]
        assert own.post("/api/auth/login/2fa", json={"challenge": start, "code": next_code(secret)}).status_code == 200
        response = own.post("/api/auth/password", json={"current_password": OTHER, "new_password": "ganz-neues-passwort",
                                                         "new_password_repeat": "ganz-neues-passwort"})
        assert response.status_code == 204
    # Gültiger, noch unbenutzter Code (der nächste Zeitschritt wurde oben eventuell schon verbraucht).
    code = next_code(secret) if action != "eigenes_passwort" else totp.totp(secret, at=time.time() + totp.PERIOD)
    if action == "admin_passwort":
        assert client.post(f"/api/users/{max_id}/password", json={"password": "ganz-neues-passwort"}).status_code == 204
    elif action == "deaktivieren":
        response = client.put(f"/api/users/{max_id}", json={"role": "operator", "active": False,
                                                            "display_name": "", "email": ""})
        assert response.status_code == 200, response.text
    elif action == "admin_2fa":
        assert client.post(f"/api/users/{max_id}/reset-2fa").status_code == 204
    elif action == "cli_passwort":
        monkeypatch.setattr(cli.getpass, "getpass", lambda prompt="": "ganz-neues-passwort")
        _run_cli(engine, monkeypatch, ["passwort-setzen", "max"])
    elif action == "cli_2fa":
        _run_cli(engine, monkeypatch, ["2fa-zuruecksetzen", "max"])

    db.expire_all()
    assert db.scalar(select(func.count()).select_from(AuthChallenge)) == 0
    response = max_client.post("/api/auth/login/2fa", json={"challenge": challenge, "code": code})
    assert response.status_code == 401


def _run_cli(engine, monkeypatch, argv):
    """Kommandozeile gegen die Testdatenbank."""
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr("certpilot.db.session.get_sessionmaker", lambda: factory)
    cli.main(argv)


# --- Befund 5: Einmalverwendung bei gleichzeitigen Anfragen ---

def _two_factor_user(db) -> tuple[User, str, list[str]]:
    user = auth.get_user(db, "admin")
    twofactor.start_enrollment(user, get_box())
    secret = get_box().decrypt(user.totp_pending_enc)
    codes = twofactor.activate(db, user, get_box(), totp.totp(secret, at=time.time() - totp.PERIOD))
    db.commit()
    return user, secret, codes


def test_totp_veralteter_lesestand(engine, db, user):
    """Zwei Anfragen lesen denselben Stand; nur die erste darf den Code verbrauchen."""
    account, secret, _ = _two_factor_user(db)
    code = totp.totp(secret)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as a, factory() as b:
        user_a, user_b = a.get(User, account.id), b.get(User, account.id)
        assert user_a.totp_last_step == user_b.totp_last_step  # gleicher (alter) Stand
        assert twofactor.verify(a, user_a, get_box(), code) == "totp"
        a.commit()
        assert twofactor.verify(b, user_b, get_box(), code) is None


def test_wiederherstellungscode_veralteter_lesestand(engine, db, user):
    account, _, codes = _two_factor_user(db)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as a, factory() as b:
        user_a, user_b = a.get(User, account.id), b.get(User, account.id)
        assert twofactor.verify(a, user_a, get_box(), codes[0]) == "recovery"
        a.commit()
        assert twofactor.verify(b, user_b, get_box(), codes[0]) is None
        b.rollback()
    with factory() as c:
        assert len(c.get(User, account.id).recovery_codes) == 9


def test_challenge_versuche_veralteter_lesestand(engine, db, user):
    account, _, _ = _two_factor_user(db)
    token = twofactor.create_challenge(db, account)
    db.commit()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    sessions = [factory() for _ in range(twofactor.CHALLENGE_ATTEMPTS + 2)]
    try:
        items = [twofactor.challenge_user(s, token)[0] for s in sessions]  # alle lesen attempts=0
        granted = 0
        for s, item in zip(sessions, items):
            granted += twofactor.reserve_attempt(s, item)
            s.commit()
        assert granted == twofactor.CHALLENGE_ATTEMPTS
    finally:
        for s in sessions:
            s.close()


def test_challenge_ergibt_nur_eine_sitzung(engine, db, user):
    account, _, _ = _two_factor_user(db)
    token = twofactor.create_challenge(db, account)
    db.commit()
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory() as a, factory() as b:
        item_a, item_b = twofactor.challenge_user(a, token)[0], twofactor.challenge_user(b, token)[0]
        assert twofactor.finish_challenge(a, item_a)
        a.commit()
        assert not twofactor.finish_challenge(b, item_b)


# --- dasselbe mit echten Threads gegen PostgreSQL ---

@pytest.fixture
def pg_factory():
    from certpilot.core import backup
    from certpilot.db.migrate import upgrade_to_head

    engine = create_engine(PG_URL, pool_size=20)
    backup._drop_everything(engine)
    upgrade_to_head(engine)
    try:
        yield sessionmaker(bind=engine, expire_on_commit=False)
    finally:
        backup._drop_everything(engine)
        engine.dispose()


def _parallel(count: int, work) -> list:
    barrier = threading.Barrier(count)
    results: list = [None] * count

    def run(index: int):
        barrier.wait()
        results[index] = work(index)

    threads = [threading.Thread(target=run, args=(i,)) for i in range(count)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    return results


def _pg_user(factory) -> tuple[int, str, list[str]]:
    with factory() as db:
        auth.create_user(db, "admin", PASSWORD)
        db.commit()
        account, secret, codes = _two_factor_user(db)
        return account.id, secret, codes


@needs_pg
def test_pg_gleicher_totp_code_ueber_verschiedene_challenges(pg_factory):
    user_id, secret, _ = _pg_user(pg_factory)
    code = totp.totp(secret)

    def attempt(_index):
        with pg_factory() as db:
            account = db.get(User, user_id)
            token = twofactor.create_challenge(db, account)
            db.commit()
            item, account = twofactor.challenge_user(db, token)
            if not twofactor.reserve_attempt(db, item):
                return None
            db.commit()
            how = twofactor.verify(db, account, get_box(), code)
            time.sleep(0.2)  # Transaktion offen halten: andere müssen auf die Zeilensperre warten
            if how and twofactor.finish_challenge(db, item):
                db.commit()
                return how
            db.rollback()
            return None

    results = _parallel(8, attempt)
    assert results.count("totp") == 1


@needs_pg
def test_pg_gleicher_wiederherstellungscode(pg_factory):
    user_id, _, codes = _pg_user(pg_factory)

    def attempt(_index):
        with pg_factory() as db:
            how = twofactor.verify(db, db.get(User, user_id), get_box(), codes[3])
            time.sleep(0.2)
            db.commit()
            return how

    assert _parallel(6, attempt).count("recovery") == 1
    with pg_factory() as db:
        assert len(db.get(User, user_id).recovery_codes) == 9


@needs_pg
def test_pg_gleichzeitige_fehlversuche(pg_factory):
    user_id, _, _ = _pg_user(pg_factory)
    with pg_factory() as db:
        token = twofactor.create_challenge(db, db.get(User, user_id))
        db.commit()

    def attempt(_index):
        with pg_factory() as db:
            item, account = twofactor.challenge_user(db, token)
            ok = twofactor.reserve_attempt(db, item)
            db.commit()
            if ok:
                auth.register_failure(db, account, "Test")
            return ok

    results = _parallel(10, attempt)
    assert results.count(True) == twofactor.CHALLENGE_ATTEMPTS
    with pg_factory() as db:
        account = db.get(User, user_id)
        # 5 Fehlversuche gezählt (keiner verloren): Konto gesperrt, Zähler zurückgesetzt
        assert account.locked_until is not None and account.failed_logins == 0
