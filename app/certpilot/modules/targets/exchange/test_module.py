"""Tests für das Zielmodul Microsoft Exchange.

Statt eines echten Exchange-Servers wird FakeExchange verwendet: ein kleiner
Nachbau mit Zertifikatsspeicher, IIS-Bindung, SMTP-Standardzertifikat und
IMAP/POP-Namen. Die PowerShell-Skripte selbst prüft test_api.py.
"""

from contextlib import contextmanager

import pytest

from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import ModuleContext, ModuleKind
from certpilot.modules.common.winrm import WinRmError
from certpilot.modules.registry import get_registry
from certpilot.modules.targets.exchange.api import ExCert, ExState
from certpilot.modules.targets.exchange.module import (
    NAME_PREFIX, Module, covers, default_mail_name, friendly_name, thumbprint,
)
from certpilot.testing import TlsTestServer, make_test_bundle

SELF = "A1" * 20  # selbstsigniertes „Microsoft Exchange“
OLD = "B2" * 20  # bisheriges, von Hand eingespieltes Zertifikat
OLDER_CP = "C3" * 20  # älteres CertPilot-Zertifikat


class FakeExchange:
    def __init__(self):
        self.certs = {
            SELF: ExCert(SELF, "Microsoft Exchange", "CN=EX", ["IMAP", "POP", "IIS", "SMTP"], "2030-01-01", True),
            OLD: ExCert(OLD, "Wildcard alt", "CN=*.example.org", ["IIS", "SMTP"], "2026-12-31"),
            OLDER_CP: ExCert(OLDER_CP, f"{NAME_PREFIX}*.example.org bis 2026-01-01", "CN=*.example.org",
                             ["SMTP"], "2026-01-01"),
        }
        self.iis, self.smtp, self.imap, self.pop = OLD, OLD, "", ""
        self.backend = OLD
        self.bound: list[tuple[str, str, str]] = []
        self.log: list[str] = []
        self.fail_enable = False
        self.fail_reset = False
        self.imported: list[tuple[bytes, str, str]] = []

    def state(self) -> ExState:
        self.log.append("state")
        return ExState(self.iis, self.smtp, self.imap, self.pop,
                       [ExCert(c.thumbprint, c.name, c.subject, list(c.services), c.not_after, c.self_signed)
                        for c in self.certs.values()], backend=self.backend, bound=list(self.bound))

    def info(self) -> dict:
        return {"fqdn": "exchange.ad.example.org", "version": "Version 15.2", "user": "AD\\certpilot",
                "state": self.state()}

    def import_pfx(self, pfx: bytes, password: str, name: str) -> str:
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import pkcs12

        key, cert, _ = pkcs12.load_key_and_certificates(pfx, password.encode())
        assert key is not None
        tp = cert.fingerprint(hashes.SHA1()).hex().upper()
        self.certs[tp] = ExCert(tp, name, "CN=*.example.org", [], "2030-01-01")
        self.imported.append((pfx, password, name))
        self.log.append(f"import {tp[:4]}")
        return tp

    def enable(self, tp: str, services: list[str]) -> None:
        if self.fail_enable:
            raise WinRmError("Exchange meldet: Zugriff verweigert")
        self.log.append(f"enable {tp[:4]} {','.join(services)}")
        cert = self.certs[tp]
        for service in services:
            name = service.upper()
            if name not in cert.services:
                cert.services.append(name)
        if "iis" in services:
            self.iis = tp
        if "smtp" in services:
            self.smtp = tp

    def set_mail_name(self, protocol: str, name: str) -> None:
        self.log.append(f"{protocol} {name}")
        setattr(self, protocol, name)

    def set_backend(self, tp: str) -> str:
        assert tp in self.certs
        self.log.append(f"backend {tp[:4]}")
        self.backend = tp
        return tp

    def restart_iis(self) -> bool:
        self.log.append("iisreset")
        if self.fail_reset:
            raise WinRmError("iisreset meldet Fehler 1")
        return True

    def remove(self, tp: str) -> None:
        self.log.append(f"remove {tp[:4]}")
        del self.certs[tp]


@pytest.fixture
def bundle() -> CertificateBundle:
    return make_test_bundle(("*.example.org", "example.org", "mail.example.org"))


@pytest.fixture
def fake() -> FakeExchange:
    return FakeExchange()


@pytest.fixture
def module(tmp_path, fake, monkeypatch) -> Module:
    config = Module.Config(host="exchange.ad.example.org", password="geheim")
    mod = Module(config, ModuleContext("Exchange", tmp_path))

    @contextmanager
    def connect():
        yield fake

    monkeypatch.setattr(mod, "connect", connect)
    return mod


def assignment(**kwargs) -> Module.Assignment:
    kwargs.setdefault("verify_tls", False)
    return Module.Assignment(**kwargs)


def test_registriert():
    cls = get_registry().get(ModuleKind.TARGET, "exchange")
    assert cls is Module
    assert cls.supports_dry_run and cls.supports_rollback and cls.supports_cleanup
    assert not cls.uses_ssh


def test_hilfen(bundle):
    assert thumbprint(bundle) == bundle.certificate().fingerprint(
        __import__("cryptography.hazmat.primitives.hashes", fromlist=["SHA1"]).SHA1()).hex().upper()
    assert friendly_name(bundle).startswith(f"{NAME_PREFIX}*.example.org bis ")
    assert default_mail_name(bundle) == "example.org"
    assert covers(bundle, "mail.example.org") and covers(bundle, "owa.example.org")
    assert not covers(bundle, "a.b.example.org") and not covers(bundle, "example.net")


def test_konfiguration_braucht_fqdn(tmp_path):
    ok = Module(Module.Config(host="exchange.ad.example.org", password="x"), ModuleContext("E", tmp_path))
    assert ok.validate_config() == []
    for host in ("192.0.2.25", "exchange"):
        mod = Module(Module.Config(host=host, password="x"), ModuleContext("E", tmp_path))
        assert any("FQDN" in e for e in mod.validate_config())


def test_zuweisung_pruefen(module):
    assert module.validate_assignment(assignment()) == []
    none = assignment(service_iis=False, service_smtp=False)
    assert any("Dienst" in e for e in module.validate_assignment(none))
    assert module.validate_assignment(assignment(service_iis=False, service_smtp=False, service_backend=True)) == []
    assert any("Reverse-Proxy" in e for e in module.validate_assignment(assignment(proxy_check=True)))


def test_verbindungstest(module):
    result = module.test_connection()
    assert result.ok
    text = "\n".join(result.details)
    assert "Kerberos" in text and "Wildcard alt" in text and "IIS (Default Web Site, 443)" in text
    assert "Exchange Back End (444): „Wildcard alt“" in text


def test_trockenlauf_aendert_nichts(module, fake, bundle):
    result = module.deploy(bundle, assignment(), dry_run=True)
    assert result.ok, result.message
    assert fake.log == ["state"]
    assert any("würde Zertifikat" in s for s in result.details)
    assert any("IIS, SMTP" in s for s in result.details)


def test_verteilen(module, fake, bundle):
    result = module.deploy(bundle, assignment())
    assert result.ok, result.message
    tp = thumbprint(bundle)
    assert fake.iis == tp and fake.smtp == tp
    assert fake.certs[tp].name == friendly_name(bundle)
    # Ältere CertPilot-Zertifikate gehen, das bisherige (für den Rücksprung) und das selbstsignierte bleiben.
    assert OLDER_CP not in fake.certs and OLD in fake.certs and SELF in fake.certs
    assert result.backup == {"thumbprint": tp, "iis": OLD, "smtp": OLD, "services": ["iis", "smtp"],
                             "imported": True}
    # Passwort der PFX ist zufällig und landet nirgends in Meldungen.
    password = fake.imported[0][1]
    assert len(password) >= 24 and password not in "\n".join(result.details)
    assert any("EC-Schlüssel" in s for s in result.details)


def test_verteilen_zweimal_importiert_nicht_neu(module, fake, bundle):
    assert module.deploy(bundle, assignment()).ok
    fake.log.clear()
    result = module.deploy(bundle, assignment())
    assert result.ok
    assert not any(e.startswith("import") for e in fake.log)
    assert "imported" not in result.backup


def test_verteilen_imap_pop(module, fake, bundle):
    result = module.deploy(bundle, assignment(service_imap=True, service_pop=True, mail_name="mail.example.org"))
    assert result.ok, result.message
    assert fake.imap == "mail.example.org" and fake.pop == "mail.example.org"
    assert result.backup["imap"] == "" and result.backup["pop"] == ""
    assert any(e.endswith("iis,smtp,imap,pop") for e in fake.log)


def test_imap_name_muss_passen(module, fake, bundle):
    result = module.deploy(bundle, assignment(service_imap=True, mail_name="mail.example.net"))
    assert not result.ok and "gilt nicht" in result.message
    assert fake.log == []


def test_fehler_beim_einschalten(module, fake, bundle):
    fake.fail_enable = True
    result = module.deploy(bundle, assignment())
    assert not result.ok and "Zugriff verweigert" in result.message
    assert result.backup["imported"] is True  # Rücksprung kann das importierte wieder löschen


def test_pruefen(module, fake, bundle):
    assert not module.verify(bundle, assignment()).ok
    module.deploy(bundle, assignment())
    result = module.verify(bundle, assignment())
    assert result.ok, result.message
    fake.iis = OLD
    result = module.verify(bundle, assignment())
    assert not result.ok and "IIS nutzt noch" in result.message


def test_pruefen_tls_und_reverse_proxy(module, fake, bundle, tmp_path):
    module.deploy(bundle, assignment())
    exchange = TlsTestServer(bundle, tmp_path)
    other = make_test_bundle(("*.example.org",))
    (tmp_path / "proxy").mkdir()
    proxy_ok = TlsTestServer(bundle, tmp_path / "proxy")
    (tmp_path / "alt").mkdir()
    proxy_alt = TlsTestServer(other, tmp_path / "alt")
    try:
        base = dict(verify_tls=True, verify_host="127.0.0.1", verify_port=exchange.port, proxy_check=True,
                    proxy_host="127.0.0.1", proxy_servername="mail.example.org")
        result = module.verify(bundle, Module.Assignment(**base, proxy_port=proxy_ok.port))
        assert result.ok, result.message
        assert "Reverse-Proxy" in result.message
        assert any("dasselbe Zertifikat" in d for d in result.details)
        result = module.verify(bundle, Module.Assignment(**base, proxy_port=proxy_alt.port))
        assert not result.ok
        assert "Reverse-Proxy passt nicht" in result.message
    finally:
        exchange.close()
        proxy_ok.close()
        proxy_alt.close()


def test_ruecksprung(module, fake, bundle):
    result = module.deploy(bundle, assignment())
    back = module.rollback(result.backup, assignment())
    assert back.ok, back.message
    assert fake.iis == OLD and fake.smtp == OLD
    assert thumbprint(bundle) not in fake.certs


def test_ruecksprung_altes_fehlt(module, fake, bundle):
    result = module.deploy(bundle, assignment())
    del fake.certs[OLD]
    back = module.rollback(result.backup, assignment())
    assert not back.ok and "gibt es nicht mehr" in back.message


def test_aufraeumen(module, fake, bundle):
    module.deploy(bundle, assignment())
    result = module.cleanup(bundle, assignment())
    assert result.ok
    assert thumbprint(bundle) in fake.certs  # noch gebunden
    assert any("bleibt" in s for s in result.details)


def test_verbindungsfehler(module, monkeypatch, bundle):
    @contextmanager
    def broken():
        raise WinRmError("Kerberos: Anmeldung abgelehnt – Passwort falsch.")
        yield  # pragma: no cover

    monkeypatch.setattr(module, "connect", broken)
    assert "Passwort falsch" in module.test_connection().message
    assert not module.deploy(bundle, assignment()).ok
    assert not module.verify(bundle, assignment()).ok


def test_back_end_standardmaessig_unveraendert(module, fake, bundle):
    assert module.deploy(bundle, assignment()).ok
    assert fake.backend == OLD and not any(entry.startswith("backend") for entry in fake.log)
    # Das Zertifikat am Back End wird beim Aufräumen nie gelöscht, auch wenn es von CertPilot ist.
    tp = thumbprint(bundle)
    fake.backend = tp
    module.cleanup(bundle, assignment())
    assert tp in fake.certs


def test_back_end_umstellen_und_zurueck(module, fake, bundle):
    tp = thumbprint(bundle)
    result = module.deploy(bundle, assignment(service_backend=True))
    assert result.ok, result.message
    assert fake.iis == fake.smtp == fake.backend == tp
    assert result.backup["backend"] == OLD
    assert any("Back End (Port 444) auf das neue" in s for s in result.details)
    assert module.verify(bundle, assignment(service_backend=True)).ok
    back = module.rollback(result.backup, assignment(service_backend=True))
    assert back.ok, back.message
    assert fake.iis == fake.smtp == fake.backend == OLD
    assert tp not in fake.certs


def test_nur_back_end(module, fake, bundle):
    tp = thumbprint(bundle)
    result = module.deploy(bundle, assignment(service_iis=False, service_smtp=False, service_backend=True))
    assert result.ok, result.message
    assert fake.backend == tp and fake.iis == OLD and not any(e.startswith("enable") for e in fake.log)
    fake.backend = OLD
    check = module.verify(bundle, assignment(service_iis=False, service_smtp=False, service_backend=True))
    assert not check.ok and "Back End" in check.message


def test_iisreset_nur_auf_wunsch_und_ganz_am_ende(module, fake, bundle):
    assert module.deploy(bundle, assignment()).ok
    assert "iisreset" not in fake.log
    fake.log.clear()
    dry = module.deploy(bundle, assignment(restart_iis=True), dry_run=True)
    assert "iisreset" not in fake.log and any("iisreset" in s for s in dry.details)
    result = module.deploy(make_test_bundle(("*.example.org",)), assignment(restart_iis=True))
    assert result.ok, result.message
    assert fake.log[-1] == "iisreset" and any("IIS neu gestartet" in s for s in result.details)


def test_iisreset_fehler_macht_nichts_rueckgaengig(module, fake, bundle):
    fake.fail_reset = True
    result = module.deploy(bundle, assignment(restart_iis=True))
    assert result.ok and fake.iis == thumbprint(bundle)
    assert any("iisreset fehlgeschlagen" in s for s in result.details)


def test_zertifikat_an_weiterer_bindung_wird_nie_geloescht(module, fake, bundle):
    """Z. B. 127.0.0.1:443 der Default Web Site: Exchange stellt sie nicht um, CertPilot löscht dort nichts."""
    fake.bound = [("Default Web Site", ":443:", OLD), ("Default Web Site", "127.0.0.1:443:", OLDER_CP)]
    result = module.deploy(bundle, assignment(remove_old=True))
    assert result.ok, result.message
    assert OLDER_CP in fake.certs
    details = module.test_connection().details
    assert any("Weitere HTTPS-Bindung" in d and "127.0.0.1:443:" in d for d in details)


def _flaky_connect(module, fake, monkeypatch, errors):
    """connect(), das zuerst die gegebenen Fehler wirft (wie während iisreset), dann funktioniert."""
    from certpilot.modules.targets.exchange import module as exchange_module

    monkeypatch.setattr(exchange_module, "READY_RETRY_EVERY", 0)
    pending = list(errors)
    attempts = []

    @contextmanager
    def connect():
        attempts.append(1)
        if pending:
            raise WinRmError(pending.pop(0))
        yield fake

    monkeypatch.setattr(module, "connect", connect)
    return attempts


def test_pruefung_wartet_bis_exchange_nach_iisreset_antwortet(module, fake, bundle, monkeypatch):
    assert module.deploy(bundle, assignment(restart_iis=True)).ok
    attempts = _flaky_connect(module, fake, monkeypatch, [
        "Exchange-Endpunkt /PowerShell (Port 80): WinRM: WinRMTransportError: Bad HTTP response returned from "
        "the server. Code: 503, Content: 'Service Unavailable'",
        "Exchange-Endpunkt /PowerShell (Port 80): WinRM: ... Code: 400, Content: '[ClientAccessServer=EX] "
        "Access Denied'",
    ])
    result = module.verify(bundle, assignment())
    assert result.ok, result.message
    assert len(attempts) == 3


def test_ruecksprung_wartet_ebenfalls(module, fake, bundle, monkeypatch):
    result = module.deploy(bundle, assignment())
    attempts = _flaky_connect(module, fake, monkeypatch, ["WinRM: Keine Antwort von exchange:5985."])
    assert module.rollback(result.backup, assignment()).ok
    assert fake.iis == OLD and len(attempts) == 2


def test_dauerhafter_fehler_wird_nicht_endlos_wiederholt(module, fake, bundle, monkeypatch):
    from certpilot.modules.targets.exchange import module as exchange_module

    assert module.deploy(bundle, assignment()).ok
    attempts = _flaky_connect(module, fake, monkeypatch, ["Kerberos: Anmeldung abgelehnt – Passwort falsch."] * 5)
    assert not module.verify(bundle, assignment()).ok
    assert len(attempts) == 1  # kein vorübergehender Fehler: sofort aufgeben
    monkeypatch.setattr(exchange_module, "READY_TIMEOUT", 0)
    attempts = _flaky_connect(module, fake, monkeypatch, ["Code: 503"] * 5)
    assert not module.verify(bundle, assignment()).ok
    assert len(attempts) == 1  # Frist abgelaufen
