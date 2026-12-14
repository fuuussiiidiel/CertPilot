"""Tests: Schreiben von Dateien per SFTP (SshHost.write_file) gegen einen echten OpenSSH-sftp-server.

Statt einer SSH-Verbindung spricht Paramiko über ein Socket-Paar direkt mit
dem Programm sftp-server von OpenSSH (gleiches Protokoll, gleiche Dateirechte-
Logik wie auf einem Zielserver). Ohne sftp-server werden die Tests übersprungen.
"""

import os
import shutil
import socket
import stat
import subprocess
from pathlib import Path

import paramiko
import pytest

from certpilot.modules.common import ssh
from certpilot.modules.common.ssh import RemoteError, SshHost

SFTP_SERVER = next((p for p in ("/usr/lib/openssh/sftp-server", "/usr/lib/sftp-server",
                                "/usr/libexec/openssh/sftp-server") if os.path.exists(p)), None)
pytestmark = pytest.mark.skipif(SFTP_SERVER is None, reason="OpenSSH sftp-server nicht installiert")


class _Pipe:
    """Was Paramikos SFTPClient von einem Kanal braucht: send, recv, close, get_name."""

    def __init__(self, sock):
        self._sock = sock

    def send(self, data):
        return self._sock.send(data)

    def recv(self, n):
        return self._sock.recv(n)

    def close(self):
        self._sock.close()

    def get_name(self):
        return "sftp-server"

    def get_transport(self):
        return None


class LocalSftpHost(SshHost):
    """SshHost mit sftp-server über ein Socket-Paar; Befehle laufen lokal."""

    def __init__(self, umask: int = 0o022):
        parent, child = socket.socketpair()
        self._proc = subprocess.Popen([SFTP_SERVER], stdin=child, stdout=child,
                                      preexec_fn=lambda: os.umask(umask))
        child.close()
        self._socket = parent
        self._sftp = paramiko.SFTPClient(_Pipe(parent))
        self.address = "test"
        self.commands: list[str] = []

    def run(self, command, timeout=ssh.COMMAND_TIMEOUT):
        self.commands.append(command)
        result = subprocess.run(["sh", "-c", command], capture_output=True, text=True)
        return result.returncode, (result.stdout + result.stderr).strip()

    def close(self):
        self._sftp.close()
        self._socket.close()
        self._proc.wait(timeout=5)


def _leftovers(folder) -> list[str]:
    return [n for n in os.listdir(folder) if ".certpilot-" in n]


@pytest.fixture
def host():
    h = LocalSftpHost()
    yield h
    h.close()


def _group() -> str:
    import grp

    return grp.getgrgid(os.getgid()).gr_name


def test_schreiben_mit_gruppe_und_rechten(host, tmp_path):
    target = tmp_path / "privkey.pem"
    host.write_file(str(target), b"GEHEIM", 0o640, _group())
    assert target.read_bytes() == b"GEHEIM"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert _leftovers(tmp_path) == []  # keine temporäre Datei übrig
    assert host.commands and host.commands[0].startswith("chgrp -h -- ")


def test_reihenfolge_exklusiv_rechte_inhalt_ersetzen(host, tmp_path, monkeypatch):
    """Die temporäre Datei hat 600, bevor ein Byte geschrieben wird; erst danach Gruppe, Rechte, Umbenennen."""
    log: list[str] = []
    target = tmp_path / "privkey.pem"
    target.write_bytes(b"ALT")
    real_open = ssh.open_exclusive

    class Recorder:
        def __init__(self, f, path):
            self._f, self._path = f, path

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self._f.close()

        def chmod(self, mode):
            log.append(f"chmod {mode:o}")
            self._f.chmod(mode)

        def write(self, data):
            local = tmp_path / os.path.basename(self._path)
            log.append(f"write (Datei hat {stat.S_IMODE(local.stat().st_mode):o})")
            self._f.write(data)

        def flush(self):
            self._f.flush()

    def recording_open(sftp, path, mode):
        f = real_open(sftp, path, mode)
        local = tmp_path / os.path.basename(path)
        log.append(f"angelegt {stat.S_IMODE(local.stat().st_mode):o}")
        return Recorder(f, path)

    real_rename = host._sftp.posix_rename
    monkeypatch.setattr(ssh, "open_exclusive", recording_open)
    monkeypatch.setattr(host._sftp, "posix_rename", lambda a, b: (log.append("umbenennen"), real_rename(a, b)))
    original_run = host.run
    monkeypatch.setattr(host, "run", lambda c, timeout=0: (log.append("chgrp"), original_run(c))[1])

    host.write_file(str(target), b"NEU", 0o640, _group())
    assert log == ["angelegt 600", "chmod 600", "write (Datei hat 600)", "chgrp", "chmod 640", "umbenennen"]
    assert target.read_bytes() == b"NEU"


def test_rechte_600_auch_bei_offener_umask(tmp_path):
    """Der Modus steht schon im OPEN-Paket: auch mit umask 000 entsteht die Datei nicht für alle lesbar."""
    host = LocalSftpHost(umask=0)
    try:
        f = ssh.open_exclusive(host._sftp, str(tmp_path / "t"), 0o600)
        f.close()
        assert stat.S_IMODE((tmp_path / "t").stat().st_mode) == 0o600
    finally:
        host.close()


def test_temporaerer_name_ist_zufaellig(host, tmp_path, monkeypatch):
    names = []
    real_open = ssh.open_exclusive
    monkeypatch.setattr(ssh, "open_exclusive", lambda s, p, m: (names.append(p), real_open(s, p, m))[1])
    for _ in range(2):
        host.write_file(str(tmp_path / "a.pem"), b"x", 0o600)
    assert len(set(names)) == 2 and all(".a.pem.certpilot-" in n for n in names)


@pytest.mark.parametrize("prepared", ["datei", "symlink", "symlink_ins_leere"])
def test_vorbereitete_datei_oder_symlink_wird_nicht_benutzt(host, tmp_path, monkeypatch, prepared):
    monkeypatch.setattr(ssh.secrets, "token_hex", lambda n: "feste")
    tmp_name = tmp_path / ".privkey.pem.certpilot-feste"
    victim = tmp_path / "opfer.txt"
    victim.write_bytes(b"UNVERAENDERT")
    if prepared == "datei":
        tmp_name.write_bytes(b"FREMD")
    elif prepared == "symlink":
        tmp_name.symlink_to(victim)
    else:
        tmp_name.symlink_to(tmp_path / "gibt-es-nicht")
    with pytest.raises(RemoteError, match="nicht exklusiv angelegt"):
        host.write_file(str(tmp_path / "privkey.pem"), b"GEHEIM", 0o600)
    assert victim.read_bytes() == b"UNVERAENDERT"
    assert not (tmp_path / "privkey.pem").exists()
    assert not (tmp_path / "gibt-es-nicht").exists()  # Symlink nicht gefolgt
    assert tmp_name.is_symlink() or tmp_name.read_bytes() == b"FREMD"  # fremde Datei nicht gelöscht


def test_fehler_beim_schreiben_raeumt_auf(host, tmp_path, monkeypatch):
    target = tmp_path / "privkey.pem"
    target.write_bytes(b"ALT")
    real_open = ssh.open_exclusive

    def failing_open(sftp, path, mode):
        f = real_open(sftp, path, mode)

        def boom(_data):
            raise OSError("Platte voll")

        f.write = boom
        return f

    monkeypatch.setattr(ssh, "open_exclusive", failing_open)
    with pytest.raises(RemoteError, match="Platte voll"):
        host.write_file(str(target), b"NEU", 0o600)
    assert target.read_bytes() == b"ALT"
    assert _leftovers(tmp_path) == []


def test_fehler_bei_der_gruppe_raeumt_auf(host, tmp_path):
    target = tmp_path / "privkey.pem"
    target.write_bytes(b"ALT")
    with pytest.raises(RemoteError, match="Gruppe gibt-es-nicht"):
        host.write_file(str(target), b"NEU", 0o640, "gibt-es-nicht")
    assert target.read_bytes() == b"ALT"
    assert _leftovers(tmp_path) == []


def test_ordner_fehlt(host, tmp_path):
    with pytest.raises(RemoteError, match="existiert nicht"):
        host.write_file(str(tmp_path / "fehlt" / "a.pem"), b"x", 0o600)


def test_sftp_server_vorhanden_in_ci():
    """Hinweis für die CI: dort soll der Test nicht stillschweigend übersprungen werden."""
    if os.environ.get("CI"):
        assert SFTP_SERVER is not None and shutil.which("sh")
