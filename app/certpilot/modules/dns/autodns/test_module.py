"""Tests für das AutoDNS-Modul (HTTP-Aufrufe werden simuliert)."""

import base64
from pathlib import Path

from certpilot.modules.base import ModuleContext, ModuleKind
from certpilot.modules.common import http
from certpilot.modules.dns.autodns.module import Config, Module
from certpilot.modules.registry import get_registry


def _module(**kwargs):
    values = {"api_user": "certpilot", "api_password": "geh:eim"} | kwargs
    return Module(Config(**values), ModuleContext("AutoDNS", Path("/tmp")))


def test_registriert():
    assert get_registry().get(ModuleKind.DNS, "autodns") is Module


def test_lego_umgebung():
    env = _module(context=7).lego_environment()
    assert env["AUTODNS_API_USER"] == "certpilot"
    assert env["AUTODNS_API_PASSWORD"] == "geh:eim"
    assert env["AUTODNS_CONTEXT"] == "7"
    assert int(env["AUTODNS_PROPAGATION_TIMEOUT"]) >= 300
    assert Module.lego_provider == "autodns"


def test_verbindungstest_erfolgreich(monkeypatch):
    calls = []

    def fake(method, url, headers=None, body=None, **kw):
        calls.append((method, url, headers, body))
        return http.HttpResponse(200, {"status": {"type": "SUCCESS"},
                                       "data": [{"origin": "b.example"}, {"origin": "a.example"}]}, "")

    monkeypatch.setattr(http, "request", fake)
    result = _module().test_connection()
    assert result.ok and result.details == ["a.example", "b.example"]
    method, url, headers, _body = calls[0]
    assert method == "POST" and url == "https://api.autodns.com/v1/zone/_search"
    assert headers["X-Domainrobot-Context"] == "4"
    assert base64.b64decode(headers["Authorization"].split()[1]) == b"certpilot:geh:eim"


def test_verbindungstest_falsche_anmeldung(monkeypatch):
    monkeypatch.setattr(http, "request", lambda *a, **k: http.HttpResponse(
        401, {"status": {"type": "ERROR", "text": "Authentication error."}}, ""))
    result = _module().test_connection()
    assert not result.ok and "lehnt die Anmeldung ab" in result.message
    assert "geh:eim" not in result.message


def test_verbindungstest_ohne_zonen(monkeypatch):
    monkeypatch.setattr(http, "request", lambda *a, **k: http.HttpResponse(
        200, {"status": {"type": "SUCCESS"}, "data": []}, ""))
    result = _module().test_connection()
    assert not result.ok and "keine DNS-Zone" in result.message


def test_verbindungstest_fehlerantwort(monkeypatch):
    monkeypatch.setattr(http, "request", lambda *a, **k: http.HttpResponse(
        500, {"status": {"type": "ERROR", "text": "Interner Fehler"}}, ""))
    result = _module().test_connection()
    assert not result.ok and "Interner Fehler" in result.message


def test_verbindungstest_netzwerkfehler(monkeypatch):
    def fail(*a, **k):
        raise http.HttpError("Keine Verbindung zu api.autodns.com")
    monkeypatch.setattr(http, "request", fail)
    result = _module().test_connection()
    assert not result.ok and "Keine Verbindung" in result.message
