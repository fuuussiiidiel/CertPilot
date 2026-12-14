"""Tests für die PowerShell-Skripte des Exchange-Moduls und die WinRM-Hilfen."""

import json
import os

import pytest

from certpilot.modules.common import winrm
from certpilot.modules.common.winrm import WinRm, WinRmError, explain, krb5_conf, principal, ps_quote, realm_for
from certpilot.modules.targets.exchange.api import ExchangeApi, parse_output, parse_state


class FakeSession:
    def __init__(self, *answers: str):
        self.answers = list(answers)
        self.scripts: list[str] = []

    def run(self, script: str) -> str:
        self.scripts.append(script)
        return self.answers.pop(0)


def test_ps_quote_wertet_nichts_aus():
    assert ps_quote("a'b") == "'a''b'"
    assert ps_quote("$(Remove-Item C:\\)") == "'$(Remove-Item C:\\)'"
    assert ps_quote("x\u2019y") == "'x\u2019\u2019y'"


def test_realm_und_principal():
    assert realm_for("exchange.ad.example.org") == "AD.EXAMPLE.ORG"
    assert realm_for("exchange.ad.example.org", "ad.example.org") == "AD.EXAMPLE.ORG"
    assert realm_for("exchange") == ""
    assert principal("certpilot", "AD.EXAMPLE.ORG") == "certpilot@AD.EXAMPLE.ORG"
    assert principal("AD\\certpilot", "AD.EXAMPLE.ORG") == "certpilot@AD.EXAMPLE.ORG"
    assert principal("certpilot@ad.example.org", "X") == "certpilot@AD.EXAMPLE.ORG"


def test_krb5_conf():
    conf = krb5_conf("exchange.ad.example.org", "AD.EXAMPLE.ORG", ["dc1.ad.example.org", "192.0.2.5"])
    assert "default_realm = AD.EXAMPLE.ORG" in conf
    assert "dns_lookup_kdc = false" in conf and "rdns = false" in conf
    assert "kdc = dc1.ad.example.org" in conf and "kdc = 192.0.2.5" in conf
    assert ".ad.example.org = AD.EXAMPLE.ORG" in conf
    assert "dns_lookup_kdc = true" in krb5_conf("exchange.ad.example.org", "AD.EXAMPLE.ORG", [])


@pytest.mark.parametrize("message, expected", [
    ("Clock skew too great", "Uhrzeit"),
    ("Cannot find KDC for realm \"AD.EXAMPLE.ORG\"", "Domänencontroller"),
    ("Preauthentication failed", "Passwort falsch"),
    ("Server not found in Kerberos database", "SPN HTTP/exchange.ad.example.org"),
    ("401 Unauthorized", "lokaler Administrator"),
    ("ConnectTimeout", "Keine Antwort"),
])
def test_fehlermeldungen(message, expected):
    assert expected in explain(RuntimeError(message), "exchange.ad.example.org", 5985, "AD.EXAMPLE.ORG")


def test_winrm_nur_kerberos_und_verschluesselt(monkeypatch):
    """Die Verbindung wird immer mit Kerberos und Nachrichtenverschlüsselung aufgebaut, NTLM nie."""
    seen = {}

    class FakeWSMan:
        def __init__(self, server, **kwargs):
            seen["server"] = server
            seen.update(kwargs)
            seen["krb5_config"] = open(os.environ["KRB5_CONFIG"]).read()
            seen["ccache"] = os.environ["KRB5CCNAME"]

        def close(self):
            seen["closed"] = True

    class FakePool:
        def __init__(self, wsman):
            pass

        def open(self):
            pass

        def close(self):
            pass

    import pypsrp.powershell
    import pypsrp.wsman

    monkeypatch.setattr(pypsrp.wsman, "WSMan", FakeWSMan)
    monkeypatch.setattr(pypsrp.powershell, "RunspacePool", FakePool)
    monkeypatch.delenv("KRB5_CONFIG", raising=False)
    client = WinRm("exchange.ad.example.org", "certpilot", "geheim", kdc="dc1.ad.example.org",
                   address="192.0.2.25")
    with client.session():
        pass
    assert seen["auth"] == "kerberos" and seen["encryption"] == "always" and seen["ssl"] is False
    assert seen["server"] == "192.0.2.25" and seen["negotiate_hostname_override"] == "exchange.ad.example.org"
    assert seen["username"] == "certpilot@AD.EXAMPLE.ORG"
    assert "kdc = dc1.ad.example.org" in seen["krb5_config"]
    assert seen["ccache"].startswith("MEMORY:")
    assert seen["closed"]
    assert "KRB5_CONFIG" not in os.environ  # wieder aufgeräumt


def test_winrm_fehler_wird_erklaert(monkeypatch):
    import pypsrp.wsman

    class Broken:
        def __init__(self, *a, **k):
            pass

        def close(self):
            pass

    class Pool:
        def __init__(self, wsman):
            pass

        def open(self):
            raise RuntimeError("Clock skew too great")

    import pypsrp.powershell

    monkeypatch.setattr(pypsrp.wsman, "WSMan", Broken)
    monkeypatch.setattr(pypsrp.powershell, "RunspacePool", Pool)
    with pytest.raises(WinRmError, match="Uhrzeit"):
        with WinRm("exchange.ad.example.org", "certpilot", "x").session():
            pass


def test_winrm_ip_wird_abgelehnt():
    with pytest.raises(WinRmError, match="FQDN"):
        with WinRm("192.0.2.25", "certpilot", "x").session():
            pass


def test_parse_output():
    assert parse_output('WARNUNG: irgendwas\n{"ok":true}') == {"ok": True}
    with pytest.raises(WinRmError, match="Exchange meldet: kaputt"):
        parse_output('{"error":"kaputt"}')
    with pytest.raises(WinRmError, match="Unerwartete Antwort"):
        parse_output("")


def test_parse_state():
    state = parse_state({"iis": "ab", "smtp": "AB", "imap": "mail.example.org", "certs": [
        {"thumbprint": "ab", "name": "CertPilot x", "services": "IMAP, POP, IIS, SMTP", "not_after": "2027-01-01"},
        {"thumbprint": "cd", "services": "None"},
        {"name": "ohne Thumbprint"},
    ]})
    assert state.iis == "AB" and state.cert("ab").services == ["IMAP", "POP", "IIS", "SMTP"]
    assert state.cert("CD").services == []
    assert len(state.certs) == 2


def test_skripte():
    session = FakeSession(json.dumps({"thumbprint": "ab"}), '{"ok":true}', '{"ok":true}', '{"ok":true}')
    api = ExchangeApi(session)
    assert api.import_pfx(b"\x00pfx", "pa'ss", "CertPilot *.example.org bis 2027-01-01") == "AB"
    api.enable("AB", ["iis", "smtp"])
    api.set_mail_name("imap", "mail.example.org")
    api.remove("CD")
    imp, ena, imap, rem = session.scripts
    for script in session.scripts:
        assert "Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn" in script
        assert "$ErrorActionPreference = 'Stop'" in script
    assert "'pa''ss'" in imp and "MachineKeySet,PersistKeySet" in imp and "'AHBmeA=='" in imp
    assert "-Thumbprint 'AB' -Services 'IIS, SMTP' -Force" in ena
    assert "Set-ImapSettings" in imap and "MSExchangeIMAP4" in imap and "'mail.example.org'" in imap
    assert "Remove-ExchangeCertificate" in rem and "'CD'" in rem and "-Confirm:$false" in rem


def test_kein_ntlm_im_code():
    source = open(winrm.__file__, encoding="utf-8").read()
    assert 'auth="kerberos"' in source and 'encryption="always"' in source
    assert 'auth="ntlm"' not in source and 'auth="negotiate"' not in source
