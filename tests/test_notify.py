"""Tests: E-Mail-Benachrichtigung (core/mail.py, core/notify.py, API)."""

import socket
import threading
from datetime import timedelta

import pytest
from sqlalchemy import select

from certpilot.core import auth, certificates, deploy, instances, mail, notify
from certpilot.db.models import AppSetting, Assignment, Certificate, Event
from certpilot.modules.base import ModuleKind
from certpilot.modules.registry import get_registry
from certpilot.testing import make_test_bundle


class SmtpTestServer:
    """Sehr kleiner SMTP-Server ohne Verschlüsselung: nimmt Mails an und merkt sie sich."""

    def __init__(self):
        self.messages: list[dict] = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn, conn.makefile("rwb") as f:
                def reply(line):
                    f.write(line.encode() + b"\r\n")
                    f.flush()

                reply("220 test ESMTP")
                message = {"to": [], "data": ""}
                while line := f.readline().decode().rstrip("\r\n"):
                    cmd = line.upper()
                    if cmd.startswith(("EHLO", "HELO")):
                        reply("250 test")
                    elif cmd.startswith("MAIL FROM"):
                        message["from"] = line[10:]
                        reply("250 ok")
                    elif cmd.startswith("RCPT TO"):
                        message["to"].append(line[8:].strip("<>"))
                        reply("250 ok")
                    elif cmd == "DATA":
                        reply("354 go")
                        data = []
                        while (part := f.readline().decode()) not in (".\r\n", ""):
                            data.append(part)
                        message["data"] = "".join(data)
                        self.messages.append(message)
                        message = {"to": [], "data": ""}
                        reply("250 queued")
                    elif cmd == "QUIT":
                        reply("221 bye")
                        break
                    else:
                        reply("250 ok")

    def close(self):
        self.sock.close()


@pytest.fixture
def smtp():
    server = SmtpTestServer()
    yield server
    server.close()


@pytest.fixture
def sent(monkeypatch):
    """Ersetzt den Versand: sammelt (Empfänger, Betreff, Text)."""
    outbox: list[tuple[list[str], str, str]] = []
    monkeypatch.setattr(mail, "send", lambda settings, to, subject, body: outbox.append((to, subject, body)))
    return outbox


def configure(db, **values):
    settings = mail.MailSettings(**({"enabled": True, "smtp_host": "127.0.0.1", "smtp_port": 25,
                                     "smtp_security": "none", "sender": "certpilot@example.org",
                                     "recipients": "ops@example.org"} | values))
    mail.save(db, settings, instances.get_box(), "test")
    db.commit()


def make_cert(db, days=90, name="Wildcard") -> Certificate:
    cert = Certificate(name=name, source="import", domains=["*.example.org"], key_type="", auto_renew=False,
                       folder=certificates.unique_folder(db, name))
    db.add(cert)
    db.flush()
    certificates.add_version(db, cert, make_test_bundle(days=days), "import", instances.get_box())
    db.commit()
    return cert


def make_assignment(db, cert) -> Assignment:
    from certpilot.core import assignments

    cls = get_registry().get(ModuleKind.TARGET, "lokaler_export")
    target = instances.save_instance(db, kind=ModuleKind.TARGET, module_cls=cls, name="Export",
                                     config=cls.Config(folder="web"), username="admin")
    a = assignments.save(db, certificate=cert, target=target, label="", config=assignments.target_class(target)
                         .Assignment(format="pem_fullchain"), auto_deploy=True, username="admin")
    db.commit()
    return a


# --- Einstellungen und Versand ---

def test_passwort_verschluesselt_gespeichert(db):
    configure(db, smtp_password="geheim-1234")
    raw = db.get(AppSetting, "mail").value
    assert raw["smtp_password"].startswith("v1:") and "geheim" not in str(raw)
    assert mail.load(db, instances.get_box()).smtp_password == "geheim-1234"


def test_pruefung_der_eingaben():
    with pytest.raises(ValueError):
        mail.MailSettings(recipients="ok@example.org, kaputt")
    assert mail.MailSettings(recipients="a@example.org; b@example.org\na@example.org").recipients == \
        "a@example.org, b@example.org"
    assert mail.MailSettings(expiry_days="1, 14,7").expiry_days == "14, 7, 1"
    with pytest.raises(ValueError):
        mail.MailSettings(expiry_days="abc")


def test_versand_ueber_smtp(smtp):
    settings = mail.MailSettings(smtp_host="127.0.0.1", smtp_port=smtp.port, smtp_security="none",
                                 sender="certpilot@example.org")
    mail.send(settings, ["ops@example.org"], "[CertPilot] Test", "Hallo Welt")
    assert smtp.messages[0]["to"] == ["ops@example.org"]
    assert "Subject: [CertPilot] Test" in smtp.messages[0]["data"] and "Hallo Welt" in smtp.messages[0]["data"]


def test_versand_fehler_verstaendlich():
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    port = closed.getsockname()[1]
    closed.close()
    settings = mail.MailSettings(smtp_host="127.0.0.1", smtp_port=port, smtp_security="none",
                                 sender="certpilot@example.org")
    with pytest.raises(mail.MailError, match="Keine Verbindung"):
        mail.send(settings, ["ops@example.org"], "x", "y")
    with pytest.raises(mail.MailError, match="SMTP-Server fehlt"):
        mail.send(mail.MailSettings(), ["ops@example.org"], "x", "y")


# --- Wer bekommt was ---

def test_uebersteuerung_je_zertifikat(db):
    cert = make_cert(db)
    settings = mail.MailSettings(on_failure=True, on_success=False)
    assert notify.wants(cert, settings, "failure") and not notify.wants(cert, settings, "success")
    cert.notify_failure, cert.notify_success = "off", "on"
    assert not notify.wants(cert, settings, "failure") and notify.wants(cert, settings, "success")


def test_empfaenger(db):
    cert = make_cert(db)
    admin = auth.create_user(db, "chefin", "ein-langes-passwort", "admin", email="chefin@example.org")
    auth.create_user(db, "leser", "ein-langes-passwort", "viewer", email="leser@example.org")
    db.commit()
    settings = mail.MailSettings(recipients="ops@example.org")
    assert notify.recipients(db, cert, settings) == ["ops@example.org"]
    settings.notify_admins = True
    assert notify.recipients(db, cert, settings) == ["ops@example.org", "chefin@example.org"]
    admin.active = False
    assert notify.recipients(db, cert, settings) == ["ops@example.org"]
    cert.notify_recipients = "web@example.org"
    assert notify.recipients(db, cert, settings) == ["web@example.org"]


# --- Verteilung ---

def test_fehlgeschlagene_verteilung_einmal_dann_entwarnung(db, sent, monkeypatch):
    configure(db)
    a = make_assignment(db, make_cert(db))
    monkeypatch.setattr(deploy, "_deploy", lambda *args: (False, False, "Ziel nicht erreichbar"))
    deploy.run_deployment(db, a, None, "automatisch")
    assert len(sent) == 1 and sent[0][1] == "[CertPilot] Verteilung fehlgeschlagen: Wildcard → Export"
    assert "Ziel nicht erreichbar" in sent[0][2] and sent[0][0] == ["ops@example.org"]
    deploy.run_deployment(db, a, None, "automatisch")  # innerhalb von 24 Stunden: keine zweite Mail
    assert len(sent) == 1
    a.failure_notified_at -= timedelta(hours=25)
    db.commit()
    deploy.run_deployment(db, a, None, "automatisch")
    assert len(sent) == 2
    monkeypatch.setattr(deploy, "_deploy", lambda *args: (True, False, "verteilt"))
    deploy.run_deployment(db, a, None, "automatisch")
    assert sent[-1][1].startswith("[CertPilot] Verteilung wieder erfolgreich")
    deploy.run_deployment(db, a, None, "automatisch")  # Erfolg ist standardmäßig aus
    assert len(sent) == 3


def test_keine_mail_bei_klick_trockenlauf_oder_ausgeschaltet(db, sent, monkeypatch):
    configure(db)
    cert = make_cert(db)
    a = make_assignment(db, cert)
    monkeypatch.setattr(deploy, "_deploy", lambda *args: (False, False, "kaputt"))
    deploy.run_deployment(db, a, "admin", "Klick")
    deploy.run_deployment(db, a, None, "automatisch", dry_run=True)
    assert sent == []
    cert.notify_failure = "off"
    db.commit()
    deploy.run_deployment(db, a, None, "automatisch")
    assert sent == []
    configure(db, enabled=False)
    cert.notify_failure = "on"
    db.commit()
    deploy.run_deployment(db, a, None, "automatisch")
    assert sent == []


def test_erfolg_wenn_eingeschaltet(db, sent, monkeypatch):
    configure(db, on_success=True)
    a = make_assignment(db, make_cert(db))
    monkeypatch.setattr(deploy, "_deploy", lambda *args: (True, False, "alles gut"))
    deploy.run_deployment(db, a, None, "automatisch")
    assert sent[0][1] == "[CertPilot] Verteilt: Wildcard → Export"


def test_mailfehler_aendert_verteilung_nicht(db, monkeypatch):
    configure(db)
    a = make_assignment(db, make_cert(db))
    monkeypatch.setattr(deploy, "_deploy", lambda *args: (False, False, "kaputt"))

    def broken(*args):
        raise mail.MailError("Keine Verbindung zu 127.0.0.1:25")

    monkeypatch.setattr(mail, "send", broken)
    d = deploy.run_deployment(db, a, None, "automatisch")
    assert not d.success and d.message == "kaputt"
    event = db.scalars(select(Event).where(Event.category == "mail")).one()
    assert not event.success and "Keine Verbindung" in event.message
    assert a.failure_notified_at is None  # beim nächsten Mal erneut versuchen


# --- Erneuerung ---

def test_erneuerung(db, sent):
    configure(db)
    cert = make_cert(db)
    notify.renewal_finished(db, cert, False, "DNS-Prüfung fehlgeschlagen", False, automatic=True)
    notify.renewal_finished(db, cert, False, "DNS-Prüfung fehlgeschlagen", True, automatic=True)
    assert [s[1] for s in sent] == ["[CertPilot] Erneuerung fehlgeschlagen: Wildcard"]
    notify.renewal_finished(db, cert, True, "gültig bis …", True, automatic=True)
    assert sent[-1][1] == "[CertPilot] Erneuerung wieder erfolgreich: Wildcard"
    notify.renewal_finished(db, cert, False, "x", False, automatic=False)  # Klick: keine Mail
    assert len(sent) == 2


# --- Ablauf ---

def test_ablaufwarnung_je_schwelle_einmal(db, sent):
    configure(db, base_url="https://certpilot.example.org:8443")
    cert = make_cert(db, days=10)
    make_cert(db, days=60, name="Lange gültig")
    assert notify.check_expiry(db) == ["Wildcard"]
    assert "läuft in 9 Tag(en) ab" in sent[0][1] or "läuft in 10 Tag(en) ab" in sent[0][1]
    assert "importiert" in sent[0][2] and f"https://certpilot.example.org:8443/zertifikate/{cert.id}" in sent[0][2]
    assert notify.check_expiry(db) == []  # gleiche Schwelle: nichts Neues
    cert.notify_state = {"expiry": {"version": cert.current.id, "level": 14}}
    cert.current.not_after = cert.current.not_after - timedelta(days=8)  # jetzt unter 7 Tagen
    db.commit()
    assert notify.check_expiry(db) == ["Wildcard"]
    # neue Version: Warnungen beginnen von vorn (hier: nicht mehr nötig)
    certificates.add_version(db, cert, make_test_bundle(days=90), "import", instances.get_box())
    db.commit()
    assert notify.check_expiry(db) == []


def test_ablaufwarnung_ausgeschaltet_oder_fehler(db, sent, monkeypatch):
    configure(db)
    cert = make_cert(db, days=5)
    cert.notify_expiry = "off"
    db.commit()
    assert notify.check_expiry(db) == [] and sent == []
    assert cert.notify_state["expiry"]["level"] == 7  # Schwelle trotzdem erledigt

    other = make_cert(db, days=5, name="Zweites")

    def broken(*args):
        raise mail.MailError("weg")

    monkeypatch.setattr(mail, "send", broken)
    assert notify.check_expiry(db) == []
    assert "expiry" not in (other.notify_state or {})  # nächster Lauf versucht es erneut


# --- API ---

def test_api_mail_einstellungen(api, db, smtp):
    response = api.get("/api/settings/mail")
    names = [f["name"] for f in response.json()["fields"]]
    assert "smtp_password" in names and "on_failure" in names
    values = {"enabled": True, "smtp_host": "127.0.0.1", "smtp_port": smtp.port, "smtp_security": "none",
              "smtp_password": "pw-123", "sender": "certpilot@example.org", "recipients": "ops@example.org",
              "expiry_days": "14, 7, 1"}
    assert api.put("/api/settings/mail", json={"values": values}).status_code == 200
    field = next(f for f in api.get("/api/settings/mail").json()["fields"] if f["name"] == "smtp_password")
    assert "pw-123" not in str(field)
    # leeres Passwort behält das gespeicherte
    api.put("/api/settings/mail", json={"values": values | {"smtp_password": ""}})
    assert mail.load(db, instances.get_box()).smtp_password == "pw-123"
    result = api.post("/api/settings/mail/test", json={}).json()
    assert result["ok"] and smtp.messages[-1]["to"] == ["ops@example.org"]
    bad = api.put("/api/settings/mail", json={"values": values | {"recipients": "kaputt"}})
    assert bad.status_code == 422 and "recipients" in bad.json()["fields"]
    incomplete = api.put("/api/settings/mail", json={"values": {"enabled": True}})
    assert incomplete.status_code == 422


def test_api_benachrichtigung_je_zertifikat(api, db):
    cert = make_cert(db)
    response = api.put(f"/api/certificates/{cert.id}/notifications",
                       json={"failure": "on", "success": "off", "expiry": "default", "recipients": "web@example.org"})
    assert response.status_code == 200
    assert response.json()["notify"] == {"failure": "on", "success": "off", "expiry": "default",
                                         "recipients": "web@example.org"}
    assert api.put(f"/api/certificates/{cert.id}/notifications", json={"failure": "vielleicht"}).status_code == 400
    assert api.put(f"/api/certificates/{cert.id}/notifications", json={"recipients": "x"}).status_code == 422


def test_api_mail_nur_admin(client, db, user):
    auth.create_user(db, "bediener", "ein-langes-passwort", "operator")
    db.commit()
    client.post("/api/auth/login", json={"username": "bediener", "password": "ein-langes-passwort"})
    assert client.get("/api/settings/mail").status_code == 200
    assert client.put("/api/settings/mail", json={"values": {}}).status_code == 403
    assert client.post("/api/settings/mail/test", json={}).status_code == 403
