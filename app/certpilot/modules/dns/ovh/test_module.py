"""Tests für das OVH-Modul (HTTP-Aufrufe werden simuliert)."""

import hashlib
from pathlib import Path

from certpilot.modules.base import ModuleContext
from certpilot.modules.common import http
from certpilot.modules.dns.ovh.module import Config, Module, signature


def _module(endpoint="ovh-eu"):
    cfg = Config(endpoint=endpoint, application_key="AK", application_secret="AS", consumer_key="CK")
    return Module(cfg, ModuleContext("OVH", Path("/tmp")))


def test_lego_umgebung():
    assert _module().lego_environment() == {
        "OVH_ENDPOINT": "ovh-eu", "OVH_APPLICATION_KEY": "AK",
        "OVH_APPLICATION_SECRET": "AS", "OVH_CONSUMER_KEY": "CK",
    }


def test_signatur_nach_ovh_verfahren():
    expected = "$1$" + hashlib.sha1(b"AS+CK+GET+https://eu.api.ovh.com/1.0/x++1700000000").hexdigest()
    assert signature("AS", "CK", "get", "https://eu.api.ovh.com/1.0/x", "", 1700000000) == expected


def _fake(responses, calls):
    def fake(method, url, headers=None, **kw):
        calls.append((method, url, headers or {}))
        return responses[url.rsplit("/", 1)[-1]]
    return fake


def test_verbindungstest_mit_rechten(monkeypatch):
    calls = []
    monkeypatch.setattr(http, "request", _fake({
        "time": http.HttpResponse(200, 1700000000, "1700000000"),
        "currentCredential": http.HttpResponse(200, {"status": "validated", "rules": [
            {"method": "POST", "path": "/domain/zone/*"}, {"method": "DELETE", "path": "/domain/zone/*"}]}, ""),
    }, calls))
    result = _module().test_connection()
    assert result.ok
    assert result.details == ["POST /domain/zone/*", "DELETE /domain/zone/*"]
    headers = calls[1][2]
    assert headers["X-Ovh-Timestamp"] == "1700000000"
    assert headers["X-Ovh-Signature"] == signature(
        "AS", "CK", "GET", "https://eu.api.ovh.com/1.0/auth/currentCredential", "", 1700000000)


def test_minimale_rechte_gelten_als_erfolg(monkeypatch):
    monkeypatch.setattr(http, "request", _fake({
        "time": http.HttpResponse(200, 1, "1"),
        "currentCredential": http.HttpResponse(403, {"errorCode": "NOT_GRANTED_CALL", "message": "x"}, ""),
    }, []))
    assert _module().test_connection().ok


def test_ungueltige_zugangsdaten(monkeypatch):
    monkeypatch.setattr(http, "request", _fake({
        "time": http.HttpResponse(200, 1, "1"),
        "currentCredential": http.HttpResponse(403, {"errorCode": "INVALID_CREDENTIAL",
                                                     "message": "Invalid credential"}, ""),
    }, []))
    result = _module().test_connection()
    assert not result.ok and "Invalid credential" in result.message


def test_nicht_freigeschalteter_consumer_key(monkeypatch):
    monkeypatch.setattr(http, "request", _fake({
        "time": http.HttpResponse(200, 1, "1"),
        "currentCredential": http.HttpResponse(200, {"status": "pendingValidation", "rules": []}, ""),
    }, []))
    result = _module().test_connection()
    assert not result.ok and "pendingValidation" in result.message
