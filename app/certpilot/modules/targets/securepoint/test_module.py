"""Tests für das Zielmodul Securepoint UTM.

Statt einer echten UTM wird FakeUtm verwendet: ein kleiner Nachbau der CLI
mit Zertifikatsliste, Variablen (extc) und den Antworten, die eine UTM mit
Firmware 14.2 auf diese Befehle gibt.
"""

import re

import pytest
from cryptography import x509

from certpilot.modules.base import ModuleContext, ModuleKind
from certpilot.modules.registry import get_registry
from certpilot.modules.targets.securepoint.module import (
    NAME_PREFIX, Module, parse_certs, parse_extc, subject_key_identifier,
)
from certpilot.modules.targets.securepoint.utm import UtmError, parse_json_answer
from certpilot.testing import TlsTestServer, make_test_bundle

VARIABLES = {
    ("webserver", "WEBUI_CERT_ID"): "754",
    ("smtpd", "TLS_CERT_CN"): "*.example.com(2)",
    ("squid-reverse", "SSLPROXY_CERT_ID"): "",
    ("cvpn", "CVPN_CERT_ID"): "0",
    ("http_proxy", "CAPTIVEPORTAL_CERT_ID"): "",
    ("http_proxy", "SSLPROXY_CERT_ID"): "670",
}


class FakeUtm:
    host_key_fingerprint = "SHA256:utm"
    new_host_key = False

    def __init__(self):
        self.next_id = 780
        self.certs: dict[int, dict] = {
            670: {"name": "Securepoint-CA", "flags": ["KEY", "CA"], "common_name": "Securepoint-CA",
                  "valid_till": "2037-12-31-23-59-59", "ski": "94:D2"},
            754: {"name": "*.example.com(2)", "flags": ["KEY"], "common_name": "*.example.com",
                  "valid_till": "2025-04-28-17-10-49", "ski": "AA:BB"},
        }
        self.values = dict(VARIABLES)
        self.log: list[str] = []
        self.stopped: set[str] = set()  # Dienste, die nicht laufen (Neustart schlägt fehl)

    # --- wie UtmCli ---

    def json(self, module, command, arguments=None):
        arguments = arguments or {}
        self.log.append(f"json {module} {' '.join(command)}")
        if (module, command) == ("system", ["info"]):
            return [{"attribute": "version", "value": "14.2.2"}, {"attribute": "licenseversion", "value": "1.0"}]
        if (module, command) == ("cert", ["get"]):
            return [self._entry(i) for i in sorted(self.certs)]
        if (module, command) == ("cert", ["import"]):
            return self._import(arguments)
        raise UtmError(f"„{module} {' '.join(command)}“: unknown command")

    def text(self, command):
        self.log.append(command)
        if m := re.fullmatch(r'extc value get application "([^"]+)"', command):
            rows = [f"           |{var:<20}|{value}" for (app, var), value in self.values.items() if app == m[1]]
            return "application|variable           |value\n" + "\n".join(rows)
        if m := re.fullmatch(r'extc value set application "([^"]+)" variable "([^"]+)" value "([^"]*)"', command):
            self.values[(m[1], m[2])] = m[3]
            return ""
        if m := re.fullmatch(r'appmgmt restart application "([^"]+)"', command):
            if m[1] in self.stopped:
                raise UtmError(f"„{command}“: failed to restart {m[1]}")
            return ""
        if command == "system config save":
            return ""
        if m := re.fullmatch(r"cert delete cert id (\d+)", command):
            self.certs.pop(int(m[1]))
            return ""
        raise UtmError(f"„{command}“: unknown command")

    def close(self):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    # --- Nachbau ---

    def _used_by(self, cert_id: int) -> str:
        name = self.certs[cert_id]["name"]
        return ",".join(app for (app, var), value in self.values.items()
                        if value == (name if var == "TLS_CERT_CN" else str(cert_id)))

    def _entry(self, cert_id: int) -> dict:
        c = self.certs[cert_id]
        return {"id": cert_id, "name": c["name"], "flags": c["flags"], "common_name": c["common_name"],
                "valid_till": c["valid_till"], "used_by_app": self._used_by(cert_id),
                "content": [{"ext_name": "X509v3 Subject Key Identifier", "ext_value": c["ski"]}]}

    def _import(self, arguments: dict):
        text = arguments["certificate"]
        try:
            cert = x509.load_pem_x509_certificates(text.encode())[0]
        except ValueError:
            raise UtmError("„cert import“: The certificate format is not supported") from None
        ski = subject_key_identifier(cert)
        if any(c["ski"] == ski for c in self.certs.values()):
            raise UtmError("„cert import“: UNIQUE constraint failed: x509.x509_subject_key_identifier")
        name = arguments["name"]
        if any(c["name"] == name for c in self.certs.values()):
            name += "(2)"
        cert_id = self.next_id
        self.next_id += 1
        flags = (["KEY"] if "PRIVATE KEY" in text else []) + (["CA"] if _is_ca(cert) else [])
        self.certs[cert_id] = {"name": name, "flags": flags, "common_name": "",
                               "valid_till": f"{cert.not_valid_after_utc:%Y-%m-%d-%H-%M-%S}", "ski": ski}
        return [{"id": cert_id}]


def _is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


@pytest.fixture
def utm(monkeypatch):
    fake = FakeUtm()
    monkeypatch.setattr(Module, "connect", lambda self, learn_host_key=False: fake)
    return fake


def _module(tmp_path, **config) -> Module:
    config.setdefault("password", "geheim")
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return Module(Module.Config(host="utm.example.org", **config), ModuleContext("UTM", work))


def _own(utm: FakeUtm) -> dict[int, dict]:
    return {i: c for i, c in utm.certs.items() if c["name"].startswith(NAME_PREFIX)}


def test_modul_wird_gefunden():
    cls = get_registry().get(ModuleKind.TARGET, "securepoint")
    assert cls is Module
    assert cls.supports_dry_run and cls.supports_rollback and cls.supports_cleanup and not cls.uses_ssh


def test_konfiguration_pruefen(tmp_path):
    assert _module(tmp_path).validate_config() == []
    assert _module(tmp_path, password="").validate_config()
    assert _module(tmp_path, username="root", password="").validate_config() == []
    m = _module(tmp_path)
    assert m.validate_assignment(Module.Assignment()) == []
    assert m.validate_assignment(Module.Assignment(webui=False))


def test_verteilen_importiert_kette_und_zertifikat(tmp_path, utm):
    bundle = make_test_bundle(("*.example.com", "example.com"))
    m = _module(tmp_path)
    result = m.deploy(bundle, Module.Assignment(webui=True, mailrelay=True))
    assert result.ok, result.message
    own = _own(utm)
    assert len(own) == 1
    new_id, new = next(iter(own.items()))
    assert new["name"] == f"CertPilot: *.example.com bis {bundle.not_after:%Y-%m-%d}"
    assert new["flags"] == ["KEY"]
    # Zwischenzertifikat einzeln, ohne Schlüssel
    assert any(c["name"] == "CertPilot Test-CA" and "KEY" not in c["flags"] for c in utm.certs.values())
    # Weboberfläche bekommt die ID, Mailrelay den Namen
    assert utm.values[("webserver", "WEBUI_CERT_ID")] == str(new_id)
    assert utm.values[("smtpd", "TLS_CERT_CN")] == new["name"]
    # Neustarts: Weboberfläche zuletzt, danach speichern
    restarts = [c for c in utm.log if c.startswith("appmgmt")]
    assert restarts == ['appmgmt restart application "smtpd"', 'appmgmt restart application "webserver"']
    assert utm.log.index("system config save") > utm.log.index(restarts[-1])
    # Sicherung für den Rücksprung
    assert result.backup["values"] == {"WEBUI_CERT_ID": "754", "TLS_CERT_CN": "*.example.com(2)"}
    assert result.backup["imported"] == [new_id]
    # Das alte Zertifikat (nicht von CertPilot) bleibt
    assert 754 in utm.certs


def test_zweite_verteilung_aendert_nichts(tmp_path, utm):
    bundle = make_test_bundle()
    m = _module(tmp_path)
    assert m.deploy(bundle, Module.Assignment()).ok
    utm.log.clear()
    result = m.deploy(bundle, Module.Assignment())
    assert result.ok, result.message
    assert not any("import" in c or c.startswith(("appmgmt", "extc value set", "system config")) for c in utm.log)
    assert any("nutzt das Zertifikat bereits" in s for s in result.details)
    assert len(_own(utm)) == 1


def test_erneuerung_raeumt_alte_zertifikate_auf(tmp_path, utm):
    m = _module(tmp_path)
    first, second, third = make_test_bundle(days=30), make_test_bundle(days=60), make_test_bundle(days=90)
    assert m.deploy(first, Module.Assignment()).ok
    first_id = next(iter(_own(utm)))
    assert m.deploy(second, Module.Assignment()).ok
    # Das vorherige bleibt für den Rücksprung
    assert first_id in utm.certs and len(_own(utm)) == 2
    result = m.deploy(third, Module.Assignment())
    assert result.ok, result.message
    assert first_id not in utm.certs and len(_own(utm)) == 2
    assert any("gelöscht" in s for s in result.details)


def test_trockenlauf_aendert_nichts(tmp_path, utm):
    before = (dict(utm.certs), dict(utm.values))
    result = _module(tmp_path).deploy(make_test_bundle(), Module.Assignment(mailrelay=True), dry_run=True)
    assert result.ok, result.message
    assert (utm.certs, utm.values) == before
    assert any("würde Zertifikat" in s for s in result.details)
    assert any("Mailrelay" in s and "*.example.com(2)" in s for s in result.details)


def test_ruecksprung_stellt_alte_werte_wieder_her(tmp_path, utm):
    m = _module(tmp_path)
    a = Module.Assignment(webui=True, mailrelay=True)
    result = m.deploy(make_test_bundle(), a)
    back = m.rollback(result.backup, a)
    assert back.ok, back.message
    assert utm.values[("webserver", "WEBUI_CERT_ID")] == "754"
    assert utm.values[("smtpd", "TLS_CERT_CN")] == "*.example.com(2)"
    assert _own(utm) == {}


def test_dienst_laeuft_nicht(tmp_path, utm):
    utm.stopped.add("squid-reverse")
    m = _module(tmp_path)
    a = Module.Assignment(webui=True, reverse_proxy=True)
    result = m.deploy(make_test_bundle(), a)
    assert result.ok, result.message
    assert "Nicht gestartet (Zertifikat ist eingetragen): squid-reverse" in result.message
    # Die Weboberfläche wurde trotzdem neu gestartet und die Konfiguration gespeichert
    assert 'appmgmt restart application "webserver"' in utm.log and "system config save" in utm.log
    new_id = next(iter(_own(utm)))
    assert utm.values[("squid-reverse", "SSLPROXY_CERT_ID")] == str(new_id)
    # Auch der Rücksprung bleibt daran nicht hängen
    back = m.rollback(result.backup, a)
    assert back.ok, back.message
    assert utm.values[("webserver", "WEBUI_CERT_ID")] == "754"
    assert utm.values[("squid-reverse", "SSLPROXY_CERT_ID")] == ""
    assert _own(utm) == {}


def test_pruefung_per_variablen_und_tls(tmp_path, utm):
    bundle = make_test_bundle()
    m = _module(tmp_path)
    assert m.deploy(bundle, Module.Assignment()).ok
    server = TlsTestServer(bundle, tmp_path)
    try:
        a = Module.Assignment(verify_host="127.0.0.1", verify_port=server.port)
        check = m.verify(bundle, a)
        assert check.ok, check.message
        utm.values[("webserver", "WEBUI_CERT_ID")] = "754"
        check = m.verify(bundle, a)
        assert not check.ok and "Weboberfläche" in check.message
    finally:
        server.close()


def test_pruefung_ohne_tls_nur_mailrelay(tmp_path, utm):
    bundle = make_test_bundle()
    m = _module(tmp_path)
    a = Module.Assignment(webui=False, mailrelay=True)
    assert m.deploy(bundle, a).ok
    check = m.verify(bundle, a)
    assert check.ok and "keine TLS-Prüfung" in check.message


def test_gleicher_schluessel_andere_laufzeit(tmp_path, utm):
    bundle = make_test_bundle()
    m = _module(tmp_path)
    assert m.deploy(bundle, Module.Assignment()).ok
    cert_id = next(iter(_own(utm)))
    utm.certs[cert_id]["valid_till"] = "2020-01-01-00-00-00"
    result = m.deploy(bundle, Module.Assignment())
    assert not result.ok and "demselben Schlüssel" in result.message


def test_aufraeumen_loescht_nur_ungenutzte_eigene(tmp_path, utm):
    m = _module(tmp_path)
    assert m.deploy(make_test_bundle(days=30), Module.Assignment()).ok
    assert m.deploy(make_test_bundle(days=60), Module.Assignment()).ok
    assert len(_own(utm)) == 2
    result = m.cleanup(None, Module.Assignment())
    assert result.ok
    assert len(_own(utm)) == 1  # das genutzte bleibt
    assert 754 in utm.certs and 670 in utm.certs
    assert any("bleibt" in s for s in result.details)


def test_verbindungstest_zeigt_firmware_und_dienste(tmp_path, utm):
    result = _module(tmp_path).test_connection()
    assert result.ok, result.message
    text = "\n".join(result.details)
    assert "Firmware: 14.2.2" in text
    assert "Weboberfläche (Admin- und User-Interface): *.example.com(2) (ID 754" in text
    assert "Mailrelay (TLS als Server): *.example.com(2) (ID 754" in text
    assert "Clientless VPN: (keins)" in text


def test_fehler_der_utm_wird_gemeldet(tmp_path, utm, monkeypatch):
    def broken(*args, **kwargs):
        raise UtmError("„cert import“: The certificate format is not supported")

    monkeypatch.setattr(utm, "_import", broken)
    result = _module(tmp_path).deploy(make_test_bundle(), Module.Assignment())
    assert not result.ok and "not supported" in result.message
    assert utm.values[("webserver", "WEBUI_CERT_ID")] == "754"


def test_json_antwort_lesen():
    ok = '{\n "result": {"module": "server", "code": 200, "status": "OK", "content": [{"id": 780}]},\n' \
         ' "version": "11.6"}\n'
    assert parse_json_answer(ok, "cert import") == [{"id": 780}]
    error = '{"result": {"code": 500, "status": "Internal server error", "message": "UNIQUE constraint failed"}}'
    with pytest.raises(UtmError, match="UNIQUE"):
        parse_json_answer(error, "cert import")
    with pytest.raises(UtmError, match="keine JSON-Antwort"):
        parse_json_answer("-- unknown command\n", "x")


def test_tabellen_lesen():
    table = ("application|variable           |value\n"
             "           |TLS_VERSION_MIN    |1.2\n"
             "           |WEBUI_CERT_ID      |754\n")
    assert parse_extc(table, "WEBUI_CERT_ID") == "754"
    assert parse_extc(table, "FEHLT") is None
    certs = parse_certs([{"id": 754, "name": "x", "flags": ["KEY"], "used_by_app": "smtpd,webserver",
                          "content": [{"ext_name": "X509v3 Subject Key Identifier", "ext_value": "ab:cd"}]},
                         {"kein": "eintrag"}])
    assert len(certs) == 1 and certs[0].used_by == ["smtpd", "webserver"] and certs[0].ski == "AB:CD"
