"""Tests für die SSH-Zielmodule (linux_ssh, apache, nginx) und ihre gemeinsame Grundlage.

Statt eines SSH-Servers wird certpilot.testing.LocalHost verwendet: dieselbe
Schnittstelle, aber Dateien und Befehle auf dem lokalen Rechner.
"""

import stat

import pytest

from certpilot.modules.base import ModuleContext
from certpilot.modules.common.ssh_target import SshAssignment, SshTargetBase
from certpilot.modules.registry import get_registry
from certpilot.modules.base import ModuleKind
from certpilot.testing import LocalHost, TlsTestServer, make_test_bundle


@pytest.fixture
def local(monkeypatch):
    host = LocalHost()
    monkeypatch.setattr(SshTargetBase, "connect", lambda self, learn_host_key=False: host)
    return host


def _module(module_id: str, tmp_path, **config):
    cls = get_registry().get(ModuleKind.TARGET, module_id)
    if module_id == "linux_ssh":
        config.setdefault("use_sudo", False)  # Befehle laufen in den Tests lokal, ohne sudo
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return cls(cls.Config(host="server.example.org", **config), ModuleContext("Test", work))


def _assignment(cls, directory, **values):
    return cls.Assignment(directory=str(directory), **values)


def test_module_werden_gefunden():
    reg = get_registry()
    for module_id in ("linux_ssh", "apache", "nginx"):
        cls = reg.get(ModuleKind.TARGET, module_id)
        assert cls is not None and cls.uses_ssh and cls.supports_rollback and cls.supports_dry_run


def test_zuweisung_pruefen(tmp_path):
    m = _module("linux_ssh", tmp_path)
    assert m.validate_assignment(_assignment(type(m), "/etc/ssl/x")) == []
    assert m.validate_assignment(_assignment(type(m), "relativ"))
    assert m.validate_assignment(_assignment(type(m), "/etc/../root"))
    assert m.validate_assignment(_assignment(type(m), "/x", format="pkcs12"))
    assert m.validate_assignment(_assignment(type(m), "/x", group="Böse Gruppe"))
    assert m.validate_assignment(_assignment(type(m), "/x", file_prefix="a/b"))


def test_verteilen_schreibt_dateien_und_fuehrt_befehle_aus(tmp_path, local):
    target = tmp_path / "ssl"
    target.mkdir()
    marker = tmp_path / "neu-geladen"
    m = _module("linux_ssh", tmp_path)
    a = _assignment(type(m), target, check_command="true", reload_command=f"touch {marker}")
    bundle = make_test_bundle()
    result = m.deploy(bundle, a)
    assert result.ok, result.details
    assert (target / "fullchain.pem").read_text() == bundle.fullchain_pem
    assert stat.S_IMODE((target / "privkey.pem").stat().st_mode) == 0o600
    assert stat.S_IMODE((target / "fullchain.pem").stat().st_mode) == 0o644
    assert marker.exists()
    assert result.backup["missing"] == [str(target / "fullchain.pem"), str(target / "privkey.pem")]
    assert result.backup["reloaded"] is True
    assert m.verify(bundle, a).ok


def test_gruppe_ergibt_640(tmp_path, local):
    target = tmp_path / "ssl"
    target.mkdir()
    m = _module("linux_ssh", tmp_path)
    m.deploy(make_test_bundle(), _assignment(type(m), target, group="ssl-cert"))
    assert stat.S_IMODE((target / "privkey.pem").stat().st_mode) == 0o640


def test_fehlgeschlagener_pruefbefehl_und_ruecksprung(tmp_path, local):
    target = tmp_path / "ssl"
    target.mkdir()
    (target / "fullchain.pem").write_text("ALT")
    (target / "fullchain.pem").chmod(0o644)
    m = _module("linux_ssh", tmp_path)
    a = _assignment(type(m), target, check_command="echo Syntaxfehler; false")
    result = m.deploy(make_test_bundle(), a)
    assert not result.ok and "Prüfbefehl fehlgeschlagen" in result.message
    assert "Syntaxfehler" in "\n".join(result.details)
    assert (target / "fullchain.pem").read_text() != "ALT"  # schon geschrieben …

    back = m.rollback(result.backup, a)  # … und jetzt wiederhergestellt
    assert (target / "fullchain.pem").read_text() == "ALT"
    assert not (target / "privkey.pem").exists()  # gab es vorher nicht
    # Der Dienst wurde nie neu geladen, also auch beim Rücksprung nicht
    assert back.ok and "kein erneutes Laden nötig" in "\n".join(back.details)
    # Sicherungen liegen nur im Arbeitsordner, mit engen Rechten
    saved = result.backup["saved"][str(target / "fullchain.pem")]
    assert stat.S_IMODE((tmp_path / "work").joinpath(saved["local"]).stat().st_mode) == 0o600


def test_trockenlauf_veraendert_nichts(tmp_path, local):
    target = tmp_path / "ssl"
    target.mkdir()
    m = _module("apache", tmp_path, use_sudo=False, configtest_command="true",
                reload_command=f"touch {tmp_path / 'reload'}")
    result = m.deploy(make_test_bundle(), _assignment(type(m), target), dry_run=True)
    assert result.ok, result.details
    assert list(target.iterdir()) == [] and not (tmp_path / "reload").exists()
    assert local.commands[-1] == "true"  # nur der Konfigurationstest lief
    assert any("würde ausführen" in d for d in result.details)

    missing = m.deploy(make_test_bundle(), _assignment(type(m), tmp_path / "neu" / "ordner"), dry_run=True)
    assert missing.ok and "würde Ordner anlegen: " + str(tmp_path / "neu") in missing.details
    assert not (tmp_path / "neu").exists()

    run = local.run
    local.run = lambda command, timeout=120: (1, "") if command.startswith("test -w") else run(command, timeout)
    blocked = m.deploy(make_test_bundle(), _assignment(type(m), tmp_path / "neu"), dry_run=True)
    assert not blocked.ok and "keine Ordner anlegen" in blocked.message


def test_apache_befehle_mit_sudo(tmp_path):
    m = _module("apache", tmp_path)
    commands = [c for _, c, _ in m.commands(SshAssignment(directory="/x"))]
    assert commands == ["sudo -n apache2ctl configtest", "sudo -n systemctl reload apache2"]
    n = _module("nginx", tmp_path, use_sudo=False)
    assert [c for _, c, _ in n.commands(SshAssignment(directory="/x"))] == ["nginx -t", "systemctl reload nginx"]


def test_verbindungstest(tmp_path, local):
    m = _module("apache", tmp_path, use_sudo=False, configtest_command="true")
    result = m.test_connection()
    assert result.ok and any("angemeldet als" in d for d in result.details)
    bad = _module("apache", tmp_path, use_sudo=False, configtest_command="false")
    assert not bad.test_connection().ok


def test_pruefung_per_tls(tmp_path, local):
    target = tmp_path / "ssl"
    target.mkdir()
    bundle, other = make_test_bundle(), make_test_bundle()
    server = TlsTestServer(bundle, tmp_path)
    try:
        m = _module("linux_ssh", tmp_path)
        a = _assignment(type(m), target, verify_host="127.0.0.1", verify_port=server.port,
                        verify_servername="www.example.org")
        m.deploy(bundle, a)
        ok = m.verify(bundle, a)
        assert ok.ok and "liefert das neue Zertifikat aus" in ok.message
        m.deploy(other, a)
        from certpilot.modules.common import tls

        result = tls.check_served_certificate("127.0.0.1", server.port, other.fingerprint_sha256, attempts=1)
        assert not result.ok and "anderes Zertifikat" in result.message
    finally:
        server.close()


def test_tls_nicht_erreichbar():
    from certpilot.modules.common import tls

    result = tls.check_served_certificate("127.0.0.1", 1, "AB", attempts=1)
    assert not result.ok and "keine TLS-Verbindung" in result.message


def test_fehlender_ordner_wird_angelegt_und_beim_ruecksprung_entfernt(tmp_path, local):
    target = tmp_path / "ssl" / "example.org"
    m = _module("linux_ssh", tmp_path)
    a = _assignment(type(m), target, check_command="false")
    result = m.deploy(make_test_bundle(), a)
    assert not result.ok
    assert result.backup["created_dirs"] == [str(tmp_path / "ssl"), str(target)]
    assert stat.S_IMODE(target.stat().st_mode) == 0o750
    assert f"Ordner angelegt: {target} (750)" in result.details

    back = m.rollback(result.backup, a)
    assert back.ok and not (tmp_path / "ssl").exists()


def test_aufraeumen_entfernt_nur_eigene_dateien(tmp_path, local):
    target = tmp_path / "ssl" / "example.org"
    m = _module("linux_ssh", tmp_path)
    a = _assignment(type(m), target)
    bundle = make_test_bundle()
    assert m.deploy(bundle, a).ok
    assert m.supports_cleanup

    (target / "fremd.conf").write_text("x")
    partly = m.cleanup(bundle, a)
    assert partly.ok and "bleibt bestehen" in partly.message
    assert sorted(p.name for p in target.iterdir()) == ["fremd.conf"]

    (target / "fremd.conf").unlink()
    (target / ".privkey.pem.certpilot-neu").write_text("Rest")
    done = m.cleanup(bundle, a)
    assert done.ok and not target.exists()
    assert (tmp_path / "ssl").exists()  # übergeordneter Ordner bleibt
    assert m.cleanup(bundle, a).ok  # Ordner gibt es nicht mehr: kein Fehler
    assert m.cleanup(None, a).ok


KEY = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample certpilot"


def test_einrichtungsskript_mit_sudo(tmp_path):
    m = _module("apache", tmp_path)
    script = m.setup_script(KEY, [SshAssignment(directory="/srv/zert/a", group="ssl-cert")])
    assert "useradd" in script and KEY in script and "install -d" in script
    assert "command -v apache2ctl" in script and "reload apache2" in script
    assert "/etc/sudoers.d/certpilot-apache" in script and "visudo -cqf" in script
    assert "usermod -aG ssl-cert" in script and "[ -d /srv/zert/a ]" in script
    assert script.startswith("# CertPilot") and "✔ CertPilot: Server eingerichtet." in script


def test_einrichtungsskript_ohne_sudo(tmp_path):
    m = _module("nginx", tmp_path, use_sudo=False)
    script = m.setup_script(KEY, [])
    assert "sudoers" not in script and "visudo" not in script and "command -v sudo" not in script
    assert "Hinweis: Ohne sudo laufen diese Befehle als certpilot" in script
    root = _module("nginx", tmp_path, use_sudo=False, username="root").setup_script(KEY, [])
    assert "useradd" not in root and "sudoers" not in root and "Ohne sudo laufen" not in root
    assert "permitrootlogin no" in root


def test_einrichtungsskript_linux_mit_eigenen_befehlen(tmp_path):
    m = _module("linux_ssh", tmp_path, use_sudo=True)
    a = type(m).Assignment(directory="/etc/ssl/certpilot/x", check_command="sudo -n postfix check",
                           reload_command="sudo -n systemctl reload postfix && sudo -n sh -c 'echo $X'")
    script = m.setup_script(KEY, [a])
    assert "command -v postfix" in script and "reload postfix" in script
    assert "bitte von Hand anlegen: sh -c 'echo $X'" in script.replace("'\"'\"'", "'")
    assert "[ -d /etc/ssl/certpilot/x ]" not in script  # legt CertPilot selbst an


def test_einrichtungsskript_ist_gueltiges_shell(tmp_path):
    import subprocess

    for module_id, extra in (("apache", {}), ("nginx", {"use_sudo": False}), ("nginx", {"use_sudo": False, "username": "root"}),
                             ("linux_ssh", {})):
        script = _module(module_id, tmp_path, **extra).setup_script(KEY, [])
        assert subprocess.run(["bash", "-n"], input=script, text=True).returncode == 0


def test_verbindungstest_hinweis_ohne_sudo(tmp_path, local):
    run = local.run
    local.run = lambda command, timeout=120: (0, "certpilot") if command == "id -un" else run(command, timeout)
    result = _module("apache", tmp_path, use_sudo=False, configtest_command="false").test_connection()
    assert not result.ok and any("ohne sudo als certpilot" in d for d in result.details)
    with_sudo = _module("apache", tmp_path, configtest_command="false").test_connection()
    assert not any("Hinweis" in d for d in with_sudo.details)


def test_suchpfad_mit_sbin():
    from certpilot.modules.common.ssh import PATH_PREFIX

    assert "/usr/sbin" in PATH_PREFIX and PATH_PREFIX.endswith("; ")


def test_sudo_haken_steuert_befehle():
    from certpilot.modules.common.ssh_target import sudo

    assert sudo(True, "systemctl reload x") == "sudo -n systemctl reload x"
    assert sudo(True, "sudo -n postfix check && systemctl reload postfix") == (
        "sudo -n postfix check && sudo -n systemctl reload postfix")
    assert sudo(False, "sudo -n postfix check; sudo systemctl reload postfix") == (
        "postfix check; systemctl reload postfix")
    assert sudo(True, "") == ""
    complex_command = "test -f x || { touch x; exit 3; }"
    assert sudo(True, complex_command) == complex_command


def test_linux_befehle_folgen_dem_haken(tmp_path):
    a_values = {"directory": "/x", "check_command": "postfix check", "reload_command": "sudo -n systemctl reload postfix"}
    with_sudo = _module("linux_ssh", tmp_path, use_sudo=True)
    a = type(with_sudo).Assignment(**a_values)
    assert [c for _, c, _ in with_sudo.commands(a)] == ["sudo -n postfix check", "sudo -n systemctl reload postfix"]
    without = _module("linux_ssh", tmp_path, username="root")
    assert [c for _, c, _ in without.commands(a)] == ["postfix check", "systemctl reload postfix"]
    script = without.setup_script(KEY, [a])
    assert "sudoers" not in script and "useradd" not in script and "Ohne sudo laufen" not in script


def test_ohne_sudo_nur_als_root(tmp_path):
    assert _module("apache", tmp_path, use_sudo=False).validate_config()
    assert _module("nginx", tmp_path, use_sudo=False, username="root").validate_config() == []
    assert _module("apache", tmp_path).validate_config() == []
    # Linux-Server: ohne Befehle geht es auch als normaler Benutzer
    assert _module("linux_ssh", tmp_path).validate_config() == []


@pytest.mark.parametrize("legacy", [False, True])
def test_pfx_pruefung_vergleicht_inhalt_nicht_bytes(tmp_path, local, legacy):
    """Eine PFX-Datei ist bei jedem Erzeugen anders (Salz) – die Prüfung muss trotzdem passen."""
    target = tmp_path / "ssl"
    target.mkdir()
    m = _module("linux_ssh", tmp_path)
    a = _assignment(type(m), target, format="pkcs12", pfx_password="geheim", pfx_legacy=legacy)
    bundle = make_test_bundle()
    assert m.deploy(bundle, a).ok
    assert m.verify(bundle, a).ok
    assert m.verify(bundle, a).ok  # zweimal: neu erzeugte PFX hat andere Bytes
    assert not m.verify(make_test_bundle(), a).ok  # anderes Zertifikat wird erkannt
    pfx = next(target.iterdir())
    pfx.write_bytes(b"kaputt")
    assert not m.verify(bundle, a).ok


def test_abbruch_beim_neuladen_gibt_sicherung_mit(tmp_path, local, monkeypatch):
    from certpilot.modules.common.ssh import RemoteError

    target = tmp_path / "ssl"
    target.mkdir()
    m = _module("linux_ssh", tmp_path)
    a = _assignment(type(m), target, reload_command="true")
    first = make_test_bundle()
    assert m.deploy(first, a).ok

    def broken(command, timeout=120):
        raise RemoteError("Verbindung abgebrochen")

    monkeypatch.setattr(local, "run", broken)
    result = m.deploy(make_test_bundle(), a)
    assert not result.ok and "abgebrochen" in result.message
    assert result.backup and result.backup["saved"]
    monkeypatch.undo()
    monkeypatch.setattr(SshTargetBase, "connect", lambda self, learn_host_key=False: local)
    m.rollback(result.backup, a)
    assert m.verify(first, a).ok
