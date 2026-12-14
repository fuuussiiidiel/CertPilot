"""Tests für das IONOS-Modul (HTTP-Aufrufe werden simuliert)."""

from pathlib import Path

from certpilot.modules.base import ModuleContext
from certpilot.modules.common import http
from certpilot.modules.dns.ionos.module import Config, Module


def _module():
    return Module(Config(api_prefix="abc", api_secret="xyz"), ModuleContext("IONOS", Path("/tmp")))


def test_lego_umgebung():
    assert _module().lego_environment() == {"IONOS_API_KEY": "abc.xyz"}


def test_verbindungstest_erfolgreich(monkeypatch):
    calls = []

    def fake(method, url, headers=None, **kw):
        calls.append((method, url, headers))
        return http.HttpResponse(200, [{"name": "b.example"}, {"name": "a.example"}], "")

    monkeypatch.setattr(http, "request", fake)
    result = _module().test_connection()
    assert result.ok and result.details == ["a.example", "b.example"]
    assert calls[0][0] == "GET" and calls[0][1].endswith("/dns/v1/zones")
    assert calls[0][2]["X-API-Key"] == "abc.xyz"


def test_verbindungstest_falscher_schluessel(monkeypatch):
    monkeypatch.setattr(http, "request", lambda *a, **k: http.HttpResponse(401, {}, ""))
    result = _module().test_connection()
    assert not result.ok and "lehnt den API-Schlüssel ab" in result.message


def test_verbindungstest_netzwerkfehler(monkeypatch):
    def fail(*a, **k):
        raise http.HttpError("Keine Verbindung zu api.hosting.ionos.com")
    monkeypatch.setattr(http, "request", fail)
    result = _module().test_connection()
    assert not result.ok and "Keine Verbindung" in result.message
