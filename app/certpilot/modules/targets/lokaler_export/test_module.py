"""Tests für das Zielmodul „Lokaler Export“ (vollständiger Ablauf mit Rücksprung)."""

import stat

import pytest

from certpilot.modules.base import ModuleContext
from certpilot.modules.targets.lokaler_export.module import Assignment, Config, Module, export_root
from certpilot.testing import make_test_bundle


@pytest.fixture
def module(tmp_path):
    return Module(Config(folder="dienst"), ModuleContext("Export", tmp_path / "work"))


def test_ordnername_wird_geprueft(tmp_path):
    bad = Module(Config(folder="../etc"), ModuleContext("x", tmp_path))
    assert bad.validate_config()


def test_zuweisung_wird_geprueft(module):
    assert module.validate_assignment(Assignment(format="pkcs12")) == ["PFX-Passwort: für PKCS#12 erforderlich."]
    assert module.validate_assignment(Assignment(format="quatsch"))
    assert module.validate_assignment(Assignment(format="pem_fullchain")) == []


def test_verbindungstest(module):
    assert module.test_connection().ok


def test_trockenlauf_schreibt_nichts(module):
    result = module.deploy(make_test_bundle(), Assignment(format="pem_fullchain"), dry_run=True)
    assert result.ok and "würde schreiben" in result.details[0]
    assert not (export_root() / "dienst" / "fullchain.pem").exists()


def test_verteilen_pruefen_und_zurueckspringen(module):
    folder = export_root() / "dienst"
    assignment = Assignment(format="pem_fullchain", file_prefix="ex_")
    first, second = make_test_bundle(), make_test_bundle()

    r1 = module.deploy(first, assignment)
    assert r1.ok
    key_file = folder / "ex_privkey.pem"
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert module.verify(first, assignment).ok

    r2 = module.deploy(second, assignment)
    assert module.verify(second, assignment).ok
    assert not module.verify(first, assignment).ok  # altes Zertifikat ist ersetzt

    module.rollback(r2.backup, assignment)
    assert module.verify(first, assignment).ok  # Rücksprung auf das alte Zertifikat


def test_rueckspung_entfernt_neu_angelegte_dateien(module):
    r = module.deploy(make_test_bundle(), Assignment(format="der"))
    module.rollback(r.backup, Assignment(format="der"))
    assert not (export_root() / "dienst" / "cert.der").exists()


def test_pfx_export(module):
    r = module.deploy(make_test_bundle(), Assignment(format="pkcs12", pfx_password="geheim"))
    assert r.ok and (export_root() / "dienst" / "certificate.pfx").exists()
    assert "geheim" not in " ".join(r.details)


def test_pfx_pruefung_vergleicht_inhalt(module):
    assignment = Assignment(format="pkcs12", pfx_password="geheim")
    bundle = make_test_bundle()
    assert module.deploy(bundle, assignment).ok
    assert module.verify(bundle, assignment).ok
    assert not module.verify(make_test_bundle(), assignment).ok


def test_schreibfehler_gibt_sicherung_mit(module, monkeypatch):
    from certpilot.modules.targets.lokaler_export import module as mod

    assignment = Assignment(format="pem_fullchain")
    first = make_test_bundle()
    assert module.deploy(first, assignment).ok
    original = mod.write_private
    calls = []

    def flaky(path, data):
        calls.append(path)
        if len(calls) == 2:
            raise OSError("Datenträger voll")
        original(path, data)

    monkeypatch.setattr(mod, "write_private", flaky)
    result = module.deploy(make_test_bundle(), assignment)
    assert not result.ok and "Datenträger voll" in result.message
    assert result.backup
    monkeypatch.undo()
    module.rollback(result.backup, assignment)
    assert module.verify(first, assignment).ok
