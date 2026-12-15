"""Tests für das Zielmodul „Windows-Server (Dateien)“.

Statt eines echten Windows-Servers wird FakeWindows verwendet: Dateien und
Ordner in einem Wörterbuch, ein Dienst. Die PowerShell-Skripte selbst prüft test_api.py.
"""

from contextlib import contextmanager

import pytest
from cryptography.hazmat.primitives.serialization import pkcs12

from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import ModuleContext, ModuleKind
from certpilot.modules.common.winrm import WinRmError
from certpilot.modules.registry import get_registry
from certpilot.modules.targets.windows_dateien.module import Module
from certpilot.testing import TlsTestServer, make_test_bundle

CONF = "C:\\Program Files\\Apache Software Foundation\\Tomcat 9.0\\conf"
PFX = CONF + "\\wildcard_example-org.pfx"


class FakeWindows:
    def __init__(self):
        self.files: dict[str, bytes] = {PFX: b"altes pfx"}
        self.dirs = {"C:\\", "C:\\Program Files", "C:\\Program Files\\Apache Software Foundation",
                     "C:\\Program Files\\Apache Software Foundation\\Tomcat 9.0", CONF}
        self.log: list[str] = []
        self.writable = True
        self.fail_restart = False

    def info(self) -> dict:
        return {"computer": "APP", "user": "AD\\certpilot", "admin": True, "version": "5.1"}

    def read(self, paths):
        return {p: self.files.get(p) for p in paths}

    def _missing(self, directory):
        missing, cur = [], directory
        while cur not in self.dirs:
            missing.append(cur)
            parent = cur.rstrip("\\").rsplit("\\", 1)[0]
            cur = parent + "\\" if parent.endswith(":") else parent
        return list(reversed(missing)), cur

    def probe(self, directory):
        missing, existing = self._missing(directory)
        return {"existing": existing, "missing": missing, "writable": self.writable,
                "error": "" if self.writable else "Zugriff verweigert"}

    def make_dirs(self, directory):
        missing, _ = self._missing(directory)
        self.dirs.update(missing)
        self.log.append(f"mkdir {len(missing)}")
        return missing

    def write(self, files):
        if not self.writable:
            raise WinRmError("PowerShell meldet: Der Zugriff auf den Pfad wurde verweigert.")
        self.files.update(files)
        self.log.append(f"write {len(files)}")
        return list(files)

    def remove_files(self, paths):
        removed = [p for p in paths if self.files.pop(p, None) is not None]
        self.log.append(f"remove {len(removed)}")
        return removed

    def remove_empty_dirs(self, directories):
        removed = []
        for d in directories:
            if not any(p.startswith(d + "\\") for p in [*self.files, *self.dirs]):
                self.dirs.discard(d)
                removed.append(d)
        return removed

    def service(self, name):
        if name not in ("Tomcat9", "Apache Tomcat 9.0 Tomcat9"):
            raise WinRmError(f"PowerShell meldet: Dienst nicht gefunden: {name}")
        return {"name": "Tomcat9", "display": "Apache Tomcat 9.0 Tomcat9", "status": "Running"}

    def restart(self, name):
        state = self.service(name)
        if self.fail_restart:
            raise WinRmError("PowerShell meldet: Der Dienst konnte nicht gestartet werden.")
        self.log.append(f"restart {state['name']}")
        return state


@pytest.fixture
def bundle() -> CertificateBundle:
    return make_test_bundle(("*.example.org", "example.org"))


@pytest.fixture
def fake() -> FakeWindows:
    return FakeWindows()


@pytest.fixture
def module(tmp_path, fake, monkeypatch) -> Module:
    mod = Module(Module.Config(host="app.ad.example.org", password="geheim"), ModuleContext("App", tmp_path))

    @contextmanager
    def connect():
        yield fake

    monkeypatch.setattr(mod, "connect", connect)
    return mod


def tomcat(**kwargs) -> Module.Assignment:
    values = {"format": "pkcs12", "directory": CONF, "file_name": "wildcard_example-org.pfx",
              "pfx_password": "changeit", "service": "Tomcat9"}
    values.update(kwargs)
    return Module.Assignment(**values)


def test_registriert():
    cls = get_registry().get(ModuleKind.TARGET, "windows_dateien")
    assert cls is Module
    assert cls.supports_dry_run and cls.supports_rollback and cls.supports_cleanup
    assert not cls.uses_ssh


def test_konfiguration_braucht_fqdn(tmp_path):
    mod = Module(Module.Config(host="192.0.2.30", password="x"), ModuleContext("App", tmp_path))
    assert any("FQDN" in e for e in mod.validate_config())


@pytest.mark.parametrize("directory, ok", [
    (CONF, True), ("D:\\Zertifikate", True), ("C:\\", True), ("C:\\a\\b\\", True),
    ("conf", False), ("/etc/ssl", False), ("C:\\a\\..\\Windows", False), ("C:\\a\\.\\b", False),
    ("\\\\server\\freigabe", False), ("C:\\a|b", False), ("C:\\a\\b ", False), ("C:\\a\nb", False),
])
def test_zielordner_pruefen(module, directory, ok):
    errors = module.validate_assignment(tomcat(directory=directory))
    assert (not any("Zielordner" in e for e in errors)) is ok


@pytest.mark.parametrize("name, ok", [
    ("wildcard_example-org.pfx", True), ("zertifikat.cer", True), ("tomcat_", True), ("", True),
    ("a/b.pfx", False), ("..\\x.pfx", False), ("a:b", False), ("x.pfx.", False), (" x.pfx", False),
    ("CON", False), ("nul.pfx", False),
])
def test_dateiname_pruefen(module, name, ok):
    errors = module.validate_assignment(tomcat(file_name=name))
    assert (not any("Dateiname" in e for e in errors)) is ok


def test_weitere_pruefungen(module):
    assert any("PFX-Passwort" in e for e in module.validate_assignment(tomcat(pfx_password="")))
    assert any("Dienst" in e for e in module.validate_assignment(tomcat(service="Tomcat*")))
    assert any("Format" in e for e in module.validate_assignment(tomcat(format="gibtsnicht")))
    assert module.validate_assignment(tomcat()) == []
    assert module.validate_assignment(tomcat(service="Apache Tomcat 9.0 Tomcat9")) == []


def test_dateinamen(module, bundle):
    assert list(module.files(bundle, tomcat())) == [PFX]
    assert list(module.files(bundle, tomcat(file_name=""))) == [CONF + "\\certificate.pfx"]
    assert list(module.files(bundle, tomcat(format="der", file_name="zertifikat.cer"))) == [CONF + "\\zertifikat.cer"]
    two = module.files(bundle, tomcat(format="pem_fullchain", file_name="tomcat_", directory="D:\\certs\\"))
    assert list(two) == ["D:\\certs\\tomcat_fullchain.pem", "D:\\certs\\tomcat_privkey.pem"]


def test_verbindungstest(module, fake):
    result = module.test_connection()
    assert result.ok
    assert "angemeldet als: AD\\certpilot" in result.details
    fake.info = lambda: {"computer": "APP", "user": "AD\\x", "admin": False, "version": "5.1"}
    assert any("kein Administrator" in d for d in module.test_connection().details)


def test_trockenlauf_aendert_nichts(module, fake, bundle):
    result = module.deploy(bundle, tomcat(), dry_run=True)
    assert result.ok, result.message
    assert f"würde ersetzen: {PFX}" in result.details
    assert any("würde Dienst neu starten: Apache Tomcat 9.0 Tomcat9" in d for d in result.details)
    assert fake.files == {PFX: b"altes pfx"}
    assert fake.log == []


def test_trockenlauf_meldet_fehlende_rechte_und_dienst(module, fake, bundle):
    fake.writable = False
    result = module.deploy(bundle, tomcat(), dry_run=True)
    assert not result.ok and "nicht schreiben" in result.message
    fake.writable = True
    result = module.deploy(bundle, tomcat(service="Tomcat8"), dry_run=True)
    assert not result.ok and "Dienst nicht gefunden" in result.message


def test_trockenlauf_neuer_ordner(module, bundle):
    result = module.deploy(bundle, tomcat(directory="C:\\Zertifikate\\neu"), dry_run=True)
    assert result.ok
    assert "würde Ordner anlegen: C:\\Zertifikate" in result.details
    assert "würde schreiben: C:\\Zertifikate\\neu\\wildcard_example-org.pfx" in result.details


def test_verteilen_tomcat(module, fake, bundle):
    result = module.deploy(bundle, tomcat())
    assert result.ok, result.message
    assert fake.log == ["mkdir 0", "write 1", "restart Tomcat9"]
    key, cert, _ = pkcs12.load_key_and_certificates(fake.files[PFX], b"changeit")
    assert key is not None and cert is not None
    assert result.backup["saved"][PFX]
    assert result.backup["restarted"] is True
    assert "Dienst Tomcat9 neu gestartet" in result.message

    check = module.verify(bundle, tomcat())
    assert check.ok, check.message


def test_pruefen_erkennt_fremde_datei(module, fake, bundle):
    module.deploy(bundle, tomcat())
    fake.files[PFX] = b"von Hand ersetzt"
    assert not module.verify(bundle, tomcat()).ok
    del fake.files[PFX]
    assert not module.verify(bundle, tomcat()).ok


def test_pruefen_per_tls(module, bundle, tmp_path):
    (tmp_path / "tls").mkdir()
    server = TlsTestServer(bundle, tmp_path / "tls")
    try:
        a = tomcat(service="", verify_host="127.0.0.1", verify_port=server.port, verify_servername="app.example.org")
        assert module.deploy(bundle, a).ok
        result = module.verify(bundle, a)
    finally:
        server.close()
    assert result.ok, result.message


def test_ruecksprung_stellt_alte_datei_wieder_her(module, fake, bundle):
    result = module.deploy(bundle, tomcat())
    fake.log.clear()
    back = module.rollback(result.backup, tomcat())
    assert back.ok, back.message
    assert fake.files[PFX] == b"altes pfx"
    assert fake.log == ["write 1", "restart Tomcat9"]


def test_ruecksprung_entfernt_neue_datei_und_ordner(module, fake, bundle):
    a = tomcat(directory="C:\\Zertifikate\\neu", service="")
    result = module.deploy(bundle, a)
    assert result.backup["created_dirs"] == ["C:\\Zertifikate", "C:\\Zertifikate\\neu"]
    back = module.rollback(result.backup, a)
    assert back.ok
    assert "C:\\Zertifikate\\neu\\wildcard_example-org.pfx" not in fake.files
    assert "C:\\Zertifikate" not in fake.dirs
    assert not any("restart" in entry for entry in fake.log)


def test_neustart_fehlgeschlagen_gibt_sicherung_mit(module, fake, bundle):
    fake.fail_restart = True
    result = module.deploy(bundle, tomcat())
    assert not result.ok and "nicht gestartet" in result.message
    assert result.backup["saved"][PFX], "ohne Sicherung kein Rücksprung"


def test_schreiben_verweigert(module, fake, bundle):
    fake.writable = False
    result = module.deploy(bundle, tomcat())
    assert not result.ok and "verweigert" in result.message
    assert fake.files == {PFX: b"altes pfx"}


def test_aufraeumen(module, fake, bundle):
    module.deploy(bundle, tomcat())
    result = module.cleanup(bundle, tomcat())
    assert result.ok
    assert PFX not in fake.files
    assert module.cleanup(None, tomcat()).ok


def test_passwort_steht_nirgends_in_meldungen(module, bundle):
    result = module.deploy(bundle, tomcat(pfx_password="Sehr-Geheim-123"))
    text = result.message + "\n".join(result.details) + repr(result.backup)
    assert "Sehr-Geheim-123" not in text
