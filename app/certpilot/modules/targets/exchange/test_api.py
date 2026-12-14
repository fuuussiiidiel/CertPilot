"""Tests für die PowerShell-Skripte des Exchange-Moduls und die WinRM-Hilfen."""

import base64
import json
import os
import shutil
import subprocess

import pytest

from certpilot.modules.common import winrm
from certpilot.modules.common.winrm import (
    PS_SINGLE_QUOTES, WinRm, WinRmError, explain, krb5_conf, principal, ps_quote, ps_text, realm_for,
)
from certpilot.modules.common.winrm import SWITCH
from certpilot.modules.targets.exchange.api import ExchangeApi, parse_cert, parse_output, parse_services


EVIL = [f"CertPilot x{q}; Write-Output INJECTION; {q}" for q in PS_SINGLE_QUOTES] + [
    "$(Write-Output INJECTION)", "`n; Write-Output INJECTION", "x\n'; Write-Output INJECTION; '"]


def test_alle_anfuehrungszeichen_werden_verdoppelt():
    assert set(PS_SINGLE_QUOTES) == {"'", "\u2018", "\u2019", "\u201a", "\u201b"}
    for q in PS_SINGLE_QUOTES:
        assert ps_quote(f"a{q}b") == f"'a{q}{q}b'"


def test_ps_text_ohne_sonderzeichen_im_skript():
    for text in EVIL:
        expression = ps_text(text)
        inner = expression.split("FromBase64String('")[1].split("')")[0]
        assert set(inner) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=")
        assert base64.b64decode(inner).decode() == text


@pytest.mark.skipif(shutil.which("pwsh") is None and not os.environ.get("CERTPILOT_REQUIRE_PWSH"),
                    reason="PowerShell (pwsh) nicht installiert")
def test_mit_echter_powershell_keine_injektion(tmp_path):
    """Jeder Text kommt in PowerShell unverändert an, nichts davon wird ausgeführt."""
    lines = []
    for i, text in enumerate(EVIL):
        lines += [f"$a = {ps_text(text)}", f"$b = {ps_quote(text)}",
                  f"Write-Output ('T{i}:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($a)))",
                  f"Write-Output ('Q{i}:' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($b)))"]
    script = tmp_path / "probe.ps1"
    script.write_text("\n".join(lines), encoding="utf-8-sig")
    out = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)], capture_output=True,
                         text=True, timeout=120).stdout
    assert "INJECTION" not in out.replace("Write-Output INJECTION", "")
    values = dict(line.split(":", 1) for line in out.splitlines() if ":" in line)
    for i, text in enumerate(EVIL):
        assert base64.b64decode(values[f"T{i}"]).decode() == text
        assert base64.b64decode(values[f"Q{i}"]).decode() == text


def test_import_skript_nutzt_base64_fuer_namen_und_passwort():
    win = FakeWin()
    ExchangeApi(win, FakeEx()).import_pfx(b"pfx", "pass'wort", "CertPilot x\u201a; Write-Output INJECTION")
    script = next(s for s in win.scripts if "FromBase64String" in s and "Import(" in s)
    assert "INJECTION" not in script and "pass'wort" not in script and "\u201a" not in script


def test_thumbprint_wird_geprueft():
    from certpilot.modules.targets.exchange.api import check_thumbprint

    assert check_thumbprint("ab" * 20) == "AB" * 20
    with pytest.raises(WinRmError):
        check_thumbprint("AB'; Write-Output x")
    with pytest.raises(WinRmError):
        ExchangeApi(FakeWin(), FakeEx()).set_backend("x")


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
        def __init__(self, wsman, configuration_name):
            seen["configuration_name"] = configuration_name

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
    assert seen["path"] == "wsman" and seen["port"] == 5985
    assert seen["configuration_name"] == "Microsoft.PowerShell"
    seen.clear()
    with WinRm("exchange.ad.example.org", "certpilot", "geheim", port=80, path="PowerShell",
               configuration_name="Microsoft.Exchange").session():
        pass
    assert seen["path"] == "PowerShell" and seen["port"] == 80 and seen["auth"] == "kerberos"
    assert seen["encryption"] == "always" and seen["configuration_name"] == "Microsoft.Exchange"
    assert "KRB5_CONFIG" not in os.environ  # wieder aufgeräumt


def test_winrm_fehler_wird_erklaert(monkeypatch):
    import pypsrp.wsman

    class Broken:
        def __init__(self, *a, **k):
            pass

        def close(self):
            pass

    class Pool:
        def __init__(self, wsman, **kwargs):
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
    with pytest.raises(WinRmError, match="Windows meldet: kaputt"):
        parse_output('{"error":"kaputt"}')
    with pytest.raises(WinRmError, match="Unerwartete Antwort"):
        parse_output("")


class PsObject:
    """So liefert pypsrp deserialisierte Objekte (GenericComplexObject)."""

    def __init__(self, **props):
        self.adapted_properties = props
        self.extended_properties = {}


class Enum:
    def __init__(self, text):
        self.text = text

    def __str__(self):
        return self.text


def test_parse_cert():
    from datetime import datetime, timezone

    cert = parse_cert(PsObject(Thumbprint="ab", FriendlyName="CertPilot x", Subject="CN=x",
                               Services=Enum("IMAP, POP, IIS, SMTP"), IsSelfSigned=False,
                               NotAfter=datetime(2027, 1, 2, tzinfo=timezone.utc)))
    assert cert.thumbprint == "AB" and cert.services == ["IMAP", "POP", "IIS", "SMTP"]
    assert cert.not_after == "2027-01-02" and not cert.self_signed
    assert parse_cert(PsObject(Thumbprint="cd", Services=Enum("None"))).services == []
    assert parse_cert(PsObject(FriendlyName="ohne")) is None


class FakeEx:
    """Exchange-Endpunkt: nur Cmdlets mit Parametern, keine Skripte."""

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    def call(self, cmdlet, **params):
        self.calls.append((cmdlet, params))
        if cmdlet == "Get-ExchangeCertificate":
            return [PsObject(Thumbprint="AB", FriendlyName="CertPilot", Services=Enum("IIS, SMTP"))]
        if cmdlet == "Get-TransportService":
            return [PsObject(InternalTransportCertificateThumbprint="ab")]
        if cmdlet in ("Get-ImapSettings", "Get-PopSettings"):
            return [PsObject(X509CertificateName="mail.example.org")]
        if cmdlet == "Get-ExchangeServer":
            return [PsObject(Fqdn="exchange.ad.example.org", AdminDisplayVersion="Version 15.2")]
        return []


class FakeWin:
    def __init__(self):
        self.scripts: list[str] = []

    def run(self, script):
        self.scripts.append(script)
        if "Get-CpSslHash" in script and "Get-Website" in script:
            return ('{"computer":"EXCHANGE","iis":"ab","user":"AD\\\\certpilot","bound":['
                    '{"site":"Default Web Site","binding":"127.0.0.1:443:","thumbprint":"cd"}]}')
        if "FromBase64String" in script:
            return '{"thumbprint":"ab"}'
        return '{"ok":true}'


def test_exchange_cmdlets_nur_am_exchange_endpunkt():
    """Kein Exchange-Cmdlet und kein Snap-in in der WinRM-Sitzung (Doppel-Hop), dort nur Windows-Dinge."""
    win, ex = FakeWin(), FakeEx()
    api = ExchangeApi(win, ex)
    state = api.state()
    assert state.iis == "AB" and state.smtp == "AB" and state.imap == "mail.example.org"
    assert state.cert("ab").services == ["IIS", "SMTP"]
    assert api.import_pfx(b"\x00pfx", "pa'ss", "CertPilot *.example.org bis 2027-01-02") == "AB"
    api.enable("AB", ["iis", "smtp"])
    api.set_mail_name("imap", "mail.example.org")
    api.remove("CD")
    assert api.info()["fqdn"] == "exchange.ad.example.org"

    for script in win.scripts:
        assert "ExchangeCertificate" not in script and "PSSnapin" not in script and "Set-Imap" not in script
    imp = next(s for s in win.scripts if "FromBase64String" in s)
    assert ps_text("pa'ss") in imp and "pa'ss" not in imp and "MachineKeySet,PersistKeySet" in imp and "'AHBmeA=='" in imp
    assert any("MSExchangeIMAP4" in s and "Restart-Service" in s for s in win.scripts)

    calls = {name: params for name, params in ex.calls}
    assert calls["Enable-ExchangeCertificate"] == {"Server": "EXCHANGE", "Thumbprint": "AB",
                                                   "Services": "IIS, SMTP", "Force": SWITCH}
    assert calls["Set-ImapSettings"] == {"Server": "EXCHANGE", "X509CertificateName": "mail.example.org"}
    assert calls["Remove-ExchangeCertificate"] == {"Server": "EXCHANGE", "Thumbprint": "CD", "Confirm": False}
    assert ("Get-ExchangeCertificate", {"Server": "EXCHANGE", "Thumbprint": "AB"}) in ex.calls


STORE = ('{"computer":"EXCHANGE","iis":"AB","user":"x","certs":['
         '{"thumbprint":"ab","name":"CertPilot neu","subject":"CN=*.example.org","not_after":"2027-03-01",'
         '"self_signed":false},'
         '{"thumbprint":"CD","name":"","subject":"CN=EXCHANGE","not_after":"2030-01-01","self_signed":true}]}')


class StoreWin(FakeWin):
    def run(self, script):
        self.scripts.append(script)
        return STORE


class TextOnly:
    """Objekt ohne lesbare Eigenschaften, nur mit Textform (X509Certificate2.ToString)."""

    types = ["Deserialized.Microsoft.Exchange.Management.SystemConfigurationTasks.ExchangeCertificate"]
    adapted_properties: dict = {}
    extended_properties: dict = {}

    def __init__(self, text):
        self.to_string = text


def test_zertifikate_aus_dem_speicher_dienste_von_exchange():
    class Ex(FakeEx):
        def call(self, cmdlet, **params):
            if cmdlet == "Get-ExchangeCertificate":
                return [PsObject(thumbprint="AB", services=Enum("IIS, SMTP")),  # Groß/Klein egal
                        TextOnly("[Subject]\n  CN=EXCHANGE\n\n[Thumbprint]\n  cd" + "0" * 38 + "\n"),
                        TextOnly("kaputt")]
            return super().call(cmdlet, **params)

    state = ExchangeApi(StoreWin(), Ex()).state()
    new, own = state.cert("AB"), state.cert("CD")
    assert new.name == "CertPilot neu" and new.services == ["IIS", "SMTP"] and new.not_after == "2027-03-01"
    assert own.self_signed and own.services == []
    assert [c.thumbprint for c in state.certs] == ["AB", "CD", "CD" + "0" * 38]
    assert len(state.notes) == 1 and "1 Antwort(en)" in state.notes[0] and "ExchangeCertificate" in state.notes[0]


def test_exchange_liefert_nichts():
    class Ex(FakeEx):
        def call(self, cmdlet, **params):
            return [] if cmdlet == "Get-ExchangeCertificate" else super().call(cmdlet, **params)

    state = ExchangeApi(StoreWin(), Ex()).state()
    assert len(state.certs) == 2 and "Server Management" in state.notes[0]


def test_dienste_als_text_oder_zahl():
    class Generic:  # pypsrp: Enum ohne Textform, Zahl in property_sets
        to_string = None
        property_sets = [24]

    assert parse_services("IMAP, POP, IIS, SMTP") == ["IMAP", "POP", "IIS", "SMTP"]
    assert parse_services(Enum("IIS, SMTP")) == ["IIS", "SMTP"]
    assert parse_services(24) == ["IIS", "SMTP"] and parse_services("3") == ["IMAP", "POP"]
    assert parse_services(Generic()) == ["IIS", "SMTP"]
    assert parse_services(0) == [] and parse_services("None") == [] and parse_services(None) == []


def test_back_end_skript():
    win = FakeWin()
    win.run = lambda script: (win.scripts.append(script), '{"backend":"%s"}' % ("ab" * 20))[1]
    assert ExchangeApi(win, FakeEx()).set_backend("ab" * 20) == "AB" * 20
    script = win.scripts[-1]
    assert f"$tp = '{'AB' * 20}'" in script and "IIS:\\SslBindings\\$ip!444" in script
    assert "'Exchange Back End'" in script and "Remove-Item $path" in script


def test_iisreset_skript():
    win = FakeWin()
    win.run = lambda script: (win.scripts.append(script), '{"up":true,"seconds":6}')[1]
    assert ExchangeApi(win, FakeEx()).restart_iis() is True
    script = win.scripts[-1]
    assert "iisreset.exe\" /noforce" in script and "$LASTEXITCODE" in script and "localhost/PowerShell" in script


def test_exchange_endpunkt_konfiguration(tmp_path):
    from certpilot.modules.base import ModuleContext
    from certpilot.modules.targets.exchange.module import Module

    mod = Module(Module.Config(host="exchange.ad.example.org", password="x"), ModuleContext("E", tmp_path))
    ex, win = mod.exchange_endpoint(), mod.winrm()
    assert (ex.port, ex.path, ex.configuration_name) == (80, "PowerShell", "Microsoft.Exchange")
    assert (win.port, win.path, win.configuration_name) == (5985, "wsman", "Microsoft.PowerShell")


def test_kein_ntlm_im_code():
    source = open(winrm.__file__, encoding="utf-8").read()
    assert 'auth="kerberos"' in source and 'encryption="always"' in source
    assert 'auth="ntlm"' not in source and 'auth="negotiate"' not in source


def test_bindungen_werden_gelesen():
    from certpilot.modules.targets.exchange.api import parse_bound

    assert parse_bound(None) == []
    assert parse_bound({"site": "A", "binding": ":443:", "thumbprint": "ab"}) == [("A", ":443:", "AB")]
    assert parse_bound([{"site": "A", "binding": ":443:"}, {"thumbprint": "cd"}]) == [("", "", "CD")]
    state = ExchangeApi(FakeWin(), FakeEx()).state()
    assert state.bound == [("Default Web Site", "127.0.0.1:443:", "CD")]


NETSH_DE = """
SSL-Zertifikatbindungen:
-------------------------

    IP:Port                      : {ipport}
    Zertifikathash               : d0a7a9f62d506bf6126b5161e84ca7868725f23b
    Anwendungs-ID                : {{4dc3e181-e14b-4a21-b022-59fc669b0914}}
    Zertifikatspeichername       : My
"""


@pytest.mark.skipif(shutil.which("pwsh") is None and not os.environ.get("CERTPILOT_REQUIRE_PWSH"),
                    reason="PowerShell (pwsh) nicht installiert")
def test_fingerabdruck_frisch_aus_http_sys(tmp_path):
    """Get-CpSslHash fragt netsh je Bindung (IP, alle Adressen, SNI) und liest den Hash sprachunabhängig."""
    from certpilot.modules.targets.exchange.api import SSL_HASH_FUNCTION

    calls = tmp_path / "aufrufe.txt"
    netsh = NETSH_DE.replace("{ipport}", "$($args[3])")
    script = tmp_path / "t.ps1"
    script.write_text(
        f"function netsh {{ Add-Content -Path '{calls}' -Value ($args -join ' '); @\"\n{netsh}\n\"@ }}\n"
        + SSL_HASH_FUNCTION
        + "\n(Get-CpSslHash ':443:' 0), (Get-CpSslHash '*:443:' 0), (Get-CpSslHash '127.0.0.1:443:' 0),"
          " (Get-CpSslHash '*:443:mail.example.org' 1), (Get-CpSslHash 'kaputt' 0) | ConvertTo-Json -Compress\n")
    out = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(script)], capture_output=True,
                         text=True, timeout=60)
    assert out.returncode == 0, out.stderr
    tp = "D0A7A9F62D506BF6126B5161E84CA7868725F23B"
    assert json.loads(out.stdout) == [tp, tp, tp, tp, ""]
    assert calls.read_text().split("\n")[:4] == [
        "http show sslcert ipport=0.0.0.0:443", "http show sslcert ipport=0.0.0.0:443",
        "http show sslcert ipport=127.0.0.1:443", "http show sslcert hostnameport=mail.example.org:443"]


def test_schalter_werden_als_true_uebertragen(monkeypatch):
    """-Force muss als -Force:$true ankommen; ohne Wert fragte Enable-ExchangeCertificate nach (SMTP)."""
    import pypsrp.powershell

    from certpilot.modules.common import winrm

    sent = []

    class FakePowerShell:
        had_errors = False

        def __init__(self, pool):
            self.streams = None

        def add_cmdlet(self, name):
            sent.append(("cmdlet", name))

        def add_parameter(self, name, value=None):
            sent.append((name, value))

        def invoke(self):
            return []

    monkeypatch.setattr(pypsrp.powershell, "PowerShell", FakePowerShell)
    winrm.WinRmSession(None).call("Enable-ExchangeCertificate", Thumbprint="AB", Force=SWITCH)
    assert ("Force", True) in sent and ("Thumbprint", "AB") in sent
