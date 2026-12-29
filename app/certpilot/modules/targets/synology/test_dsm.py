"""Tests für den HTTPS-Client der DSM-API gegen einen kleinen lokalen Server."""

import email
import json
import ssl
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from certpilot.core.totp import TotpError, totp
from certpilot.modules.targets.synology.dsm import DsmClient, DsmError, encode_multipart
from certpilot.testing import make_test_bundle


class FakeDsmServer:
    """Beantwortet login, list, import und logout wie DSM 7.4."""

    def __init__(self, tmp_path, password="geheim"):
        self.bundle = make_test_bundle(("nas.example.org",))
        cert_file, key_file = tmp_path / "nas.crt", tmp_path / "nas.key"
        cert_file.write_text(self.bundle.fullchain_pem)
        key_file.write_text(self.bundle.key_pem)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        self.requests: list[dict] = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(self.path).query))
                if self.headers.get("Content-Type", "").startswith("multipart/"):
                    message = email.message_from_bytes(
                        f"Content-Type: {self.headers['Content-Type']}\r\n\r\n".encode() + body)
                    fields = {part.get_param("name", header="content-disposition"): part.get_payload(decode=True)
                              for part in message.get_payload()}
                else:
                    fields = dict(urllib.parse.parse_qsl(body.decode()))
                params = query | {k: v.decode() if isinstance(v, bytes) else v for k, v in fields.items()}
                server.requests.append({"params": params, "fields": fields, "token": self.headers.get("X-SYNO-TOKEN")})
                answer = server.answer(params, fields)
                data = json.dumps(answer).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.password = password
        self.logins = 0
        self.drop_sessions = 0  # so viele Anfragen nach einer Anmeldung mit 119 ablehnen (DSM-Aussetzer)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.handle_error = lambda request, address: None  # abgebrochene Prüf-Handshakes nicht ausgeben
        self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def answer(self, params, fields):
        method = params.get("method")
        if method == "login":
            if params.get("passwd") != self.password:
                return {"success": False, "error": {"code": 400}}
            self.logins += 1
            return {"success": True, "data": {"sid": f"SID{self.logins}", "synotoken": f"TOKEN{self.logins}"}}
        if params.get("_sid") != f"SID{self.logins}":
            return {"success": False, "error": {"code": 119}}
        if self.drop_sessions and method != "logout":
            self.drop_sessions -= 1
            self.logins += 1000  # alte Sitzung gilt nicht mehr
            return {"success": False, "error": {"code": 119}}
        if method == "list":
            return {"success": True, "data": {"certificates": [{"id": "abc", "desc": "x", "services": []}]}}
        if method == "import":
            return {"success": True, "data": {"id": "new1"}}
        if method == "logout":
            return {"success": True}
        return {"success": False, "error": {"code": 103}}

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture
def server(tmp_path):
    srv = FakeDsmServer(tmp_path)
    yield srv
    srv.close()


def client(server, trusted=(), learn=False, password="geheim"):
    return DsmClient("127.0.0.1", server.port, "certpilot", password, trusted=set(trusted), learn=learn,
                     fingerprint_file="/home/certpilot/data/x/tls_fingerprints.json")


def test_unknown_certificate_is_refused_before_login(server):
    with pytest.raises(DsmError, match="noch unbekannt"):
        client(server)
    assert not server.requests  # kein Passwort an einen unbekannten Server


def test_first_connection_test_learns_fingerprint(server):
    with client(server, learn=True) as dsm:
        assert dsm.new_fingerprint and dsm.served_fingerprint == server.bundle.fingerprint_sha256.upper()
        assert dsm.list_certs()[0]["id"] == "abc"
    assert server.requests[-1]["params"]["method"] == "logout"


def test_changed_certificate_is_refused(server):
    with pytest.raises(DsmError, match="hat sich geändert.*tls_fingerprints.json"):
        client(server, trusted={"00" * 32}, learn=True)
    assert not server.requests


def test_session_token_and_import(server):
    with client(server, trusted={server.bundle.fingerprint_sha256}) as dsm:
        assert dsm.trust == "bekannter Fingerprint"
        new_id = dsm.import_cert(server.bundle.key_pem, server.bundle.cert_pem, server.bundle.chain_pem,
                                 "CertPilot: nas bis 2030-01-01", True)
    assert new_id == "new1"
    login, upload = server.requests[0], server.requests[1]
    assert login["params"]["enable_syno_token"] == "yes" and login["params"]["account"] == "certpilot"
    assert upload["token"] == "TOKEN1"
    assert upload["params"]["SynoToken"] == "TOKEN1" and upload["params"]["_sid"] == "SID1"
    assert upload["params"]["desc"] == "CertPilot: nas bis 2030-01-01" and upload["params"]["as_default"] == "true"
    assert upload["fields"]["key"] == server.bundle.key_pem.encode()
    assert upload["fields"]["inter_cert"] == server.bundle.chain_pem.encode()


def test_login_error_is_explained(server):
    with pytest.raises(DsmError, match="Passwort falsch.*400"):
        client(server, trusted={server.bundle.fingerprint_sha256}, password="falsch")


def test_unknown_method_error(server):
    with client(server, trusted={server.bundle.fingerprint_sha256}) as dsm:
        with pytest.raises(DsmError, match="Methode nicht.*103"):
            dsm.set_default("abc", "x")


def test_connection_refused():
    with pytest.raises(DsmError, match="lehnt die Verbindung ab"):
        DsmClient("127.0.0.1", 1, "u", "p", trusted=set())


def test_totp_rfc6238():
    secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"  # „12345678901234567890“
    assert totp(secret, at=59, digits=8) == "94287082"
    assert totp(secret, at=1111111109) == "081804"
    with pytest.raises(TotpError):
        totp("!!!")


def test_multipart_encoding():
    body, content_type = encode_multipart({"id": ""}, {"cert": ("cert.pem", b"PEM")})
    message = email.message_from_bytes(f"Content-Type: {content_type}\r\n\r\n".encode() + body)
    parts = {p.get_param("name", header="content-disposition"): p.get_payload(decode=True)
             for p in message.get_payload()}
    assert parts == {"id": b"", "cert": b"PEM"}


def test_verworfene_sitzung_wird_neu_angemeldet(server):
    """DSM verwirft gelegentlich eine gerade vergebene Sitzung (Fehler 119): einmal neu anmelden, wiederholen."""
    with client(server, trusted={server.bundle.fingerprint_sha256}) as dsm:
        server.drop_sessions = 1
        assert dsm.list_certs()[0]["id"] == "abc"
        server.drop_sessions = 1
        assert dsm.import_cert(server.bundle.key_pem, server.bundle.cert_pem, "", "x", False) == "new1"
    methods = [r["params"]["method"] for r in server.requests]
    assert methods == ["login", "list", "login", "list", "import", "login", "import", "logout"]
    upload = server.requests[-2]
    assert upload["params"]["_sid"] == f"SID{server.logins}" and upload["token"] == f"TOKEN{server.logins}"


def test_dauerhaft_verworfene_sitzung_wird_gemeldet(server):
    server.drop_sessions = 2
    with client(server, trusted={server.bundle.fingerprint_sha256}) as dsm, \
            pytest.raises(DsmError, match="Sitzung ungültig") as info:
        dsm.list_certs()
    assert info.value.code == 119
    assert [r["params"]["method"] for r in server.requests].count("login") == 2


def test_falsches_passwort_wird_nicht_wiederholt(server):
    with pytest.raises(DsmError, match="Passwort falsch"):
        client(server, trusted={server.bundle.fingerprint_sha256}, password="falsch")
    assert len(server.requests) == 1


def test_neu_anmelden_mit_totp_wartet_auf_neuen_code(server, monkeypatch):
    """DSM nimmt einen TOTP-Code nur einmal: die zweite Anmeldung wartet auf den nächsten Zeitschritt."""
    from certpilot.modules.targets.synology import dsm as dsm_module

    clock = {"now": 1_000_000_005.0}
    monkeypatch.setattr(dsm_module.time, "time", lambda: clock["now"])
    monkeypatch.setattr(dsm_module.time, "sleep", lambda seconds: clock.__setitem__("now", clock["now"] + seconds))
    secret = "JBSWY3DPEHPK3PXP"
    with DsmClient("127.0.0.1", server.port, "certpilot", "geheim", trusted={server.bundle.fingerprint_sha256},
                   otp_secret=secret) as nas:
        server.drop_sessions = 1
        nas.list_certs()
    codes = [r["params"]["otp_code"] for r in server.requests if r["params"]["method"] == "login"]
    assert len(codes) == 2 and codes[0] != codes[1]
    assert clock["now"] >= 1_000_000_010.0  # bis zum nächsten 30-Sekunden-Schritt gewartet
