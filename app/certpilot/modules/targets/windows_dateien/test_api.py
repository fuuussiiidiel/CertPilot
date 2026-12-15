"""Tests der PowerShell-Skripte des Moduls „Windows-Server (Dateien)“.

Die Datei-Skripte laufen mit einer echten PowerShell (pwsh) gegen einen
temporären Ordner. In CI ist pwsh Pflicht (CERTPILOT_REQUIRE_PWSH=1).
"""

import os
import shutil
import subprocess

import pytest

from certpilot.modules.common.winrm import WinRmError
from certpilot.modules.targets.windows_dateien import api
from certpilot.modules.targets.windows_dateien.api import WindowsFiles

needs_pwsh = pytest.mark.skipif(shutil.which("pwsh") is None and not os.environ.get("CERTPILOT_REQUIRE_PWSH"),
                                reason="PowerShell (pwsh) nicht installiert")

EVIL = "x'; Write-Output INJECTION; '’$(Write-Output INJECTION)`n"


class PwshSession:
    """Wie WinRmSession.run, aber mit einer lokalen PowerShell."""

    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.count = 0

    def run(self, script: str) -> str:
        self.count += 1
        path = self.tmp_path / f"skript{self.count}.ps1"
        path.write_text(script, encoding="utf-8-sig")
        done = subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File", str(path)], capture_output=True,
                              text=True, timeout=120, check=False)
        if done.returncode != 0:
            raise WinRmError(f"PowerShell meldet: {done.stderr.strip()[:300]}")
        assert "INJECTION" not in [line.strip() for line in done.stdout.splitlines()], "Eingabe wurde ausgeführt"
        return done.stdout


@pytest.fixture
def files(tmp_path) -> WindowsFiles:
    return WindowsFiles(PwshSession(tmp_path))


@needs_pwsh
def test_schreiben_lesen_ersetzen(files, tmp_path):
    target = tmp_path / "ziel"
    target.mkdir()
    a, b = str(target / "a.pfx"), str(target / "b.pem")
    assert files.write({a: b"\x00\x01binaer", b: b"text\n"}) == [a, b]
    assert (target / "a.pfx").read_bytes() == b"\x00\x01binaer"
    # Ersetzen einer vorhandenen Datei, keine temporäre Datei bleibt liegen
    files.write({a: b"neu"})
    assert (target / "a.pfx").read_bytes() == b"neu"
    assert sorted(p.name for p in target.iterdir()) == ["a.pfx", "b.pem"]
    assert files.read([a, str(target / "fehlt.pfx")]) == {a: b"neu", str(target / "fehlt.pfx"): None}


@needs_pwsh
def test_eine_datei_lesen_liefert_trotzdem_liste(files, tmp_path):
    p = tmp_path / "x.cer"
    p.write_bytes(b"cer")
    assert files.read([str(p)]) == {str(p): b"cer"}


@needs_pwsh
def test_ordner_anlegen_und_wieder_entfernen(files, tmp_path):
    deep = tmp_path / "eins" / "zwei" / "drei"
    probe = files.probe(str(deep))
    assert probe["writable"] is True
    assert probe["missing"] == [str(tmp_path / "eins"), str(tmp_path / "eins" / "zwei"), str(deep)]
    assert not (tmp_path / "eins").exists(), "Trockenlauf darf nichts anlegen"
    assert list(tmp_path.glob(".certpilot-schreibtest*")) == []

    created = files.make_dirs(str(deep))
    assert created == probe["missing"]
    assert deep.is_dir()
    assert files.make_dirs(str(deep)) == []

    (deep / "rest.txt").write_text("fremd")
    assert files.remove_empty_dirs(list(reversed(created))) == []  # nicht leer: bleibt
    (deep / "rest.txt").unlink()
    assert files.remove_empty_dirs(list(reversed(created))) == list(reversed(created))
    assert not (tmp_path / "eins").exists()


@needs_pwsh
def test_dateien_entfernen_auch_liegengebliebene(files, tmp_path):
    p = tmp_path / "c.pfx"
    p.write_bytes(b"x")
    (tmp_path / ("c.pfx" + api.TEMP_SUFFIX)).write_bytes(b"halb")
    removed = files.remove_files([str(p), str(tmp_path / "gibtsnicht.pfx")])
    assert sorted(removed) == sorted([str(p), str(p) + api.TEMP_SUFFIX])
    assert not p.exists()


@needs_pwsh
def test_pfade_mit_sonderzeichen_werden_nicht_ausgefuehrt(files, tmp_path):
    folder = tmp_path / "Program Files (x86)"
    folder.mkdir()
    name = str(folder / ("a" + EVIL.replace("\n", "") + ".pfx"))
    files.write({name: b"ok"})
    assert files.read([name]) == {name: b"ok"}


def test_skripte_enthalten_eingaben_nur_base64():
    scripts = [api.read_script([EVIL]), api.probe_script(EVIL), api.make_dirs_script(EVIL),
               api.write_script({EVIL: b"daten"}), api.remove_files_script([EVIL]),
               api.remove_empty_dirs_script([EVIL]), api.service_script(EVIL), api.restart_script(EVIL)]
    for script in scripts:
        assert "INJECTION" not in script


def test_dienst_skripte_starten_neu_und_warten():
    script = api.restart_script("Tomcat9")
    assert "Restart-Service -InputObject $s -Force" in script
    assert f"FromSeconds({api.SERVICE_WAIT_SECONDS})" in script
    assert "-DisplayName" in script


def test_antwort_ohne_json():
    with pytest.raises(WinRmError, match="keine Antwort"):
        api.parse("  \n")
    with pytest.raises(WinRmError, match="Unerwartete Antwort"):
        api.parse("kein json")
    assert api.parse("Warnung\n{\"a\": 1}") == {"a": 1}
