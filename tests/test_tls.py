"""Tests: TLS-Prüfung mit STARTTLS (modules/common/tls.py)."""

import pytest

from certpilot.modules.common import tls
from certpilot.testing import TlsTestServer, make_test_bundle


@pytest.mark.parametrize("protocol", ["smtp", "imap", "pop3", "ftp"])
def test_starttls(tmp_path, protocol):
    bundle = make_test_bundle()
    server = TlsTestServer(bundle, tmp_path, starttls=protocol)
    try:
        result = tls.check_served_certificate("127.0.0.1", server.port, bundle.fingerprint_sha256,
                                              attempts=1, protocol=protocol)
        assert result.ok, result.message
        assert tls.LABELS[protocol] in result.message
    finally:
        server.close()


def test_starttls_abgelehnt(tmp_path):
    bundle = make_test_bundle()
    server = TlsTestServer(bundle, tmp_path, starttls="smtp", refuse=True)
    try:
        result = tls.check_served_certificate("127.0.0.1", server.port, bundle.fingerprint_sha256,
                                              attempts=1, protocol="smtp")
        assert not result.ok
        assert "STARTTLS fehlgeschlagen: Server bietet kein STARTTLS an: 502" in result.message
    finally:
        server.close()


def test_falsches_protokoll(tmp_path):
    # Direktes TLS gegen einen STARTTLS-Server scheitert verständlich
    bundle = make_test_bundle()
    server = TlsTestServer(bundle, tmp_path, starttls="smtp")
    try:
        result = tls.check_served_certificate("127.0.0.1", server.port, bundle.fingerprint_sha256,
                                              attempts=1, protocol="tls")
        assert not result.ok and "keine TLS-Verbindung" in result.message
    finally:
        server.close()


def test_automatisch_nach_port():
    assert tls.resolve_protocol("auto", 25) == "smtp"
    assert tls.resolve_protocol("auto", 587) == "smtp"
    assert tls.resolve_protocol("auto", 143) == "imap"
    assert tls.resolve_protocol("auto", 110) == "pop3"
    assert tls.resolve_protocol("auto", 21) == "ftp"
    assert tls.resolve_protocol("auto", 443) == "tls"
    assert tls.resolve_protocol("auto", 465) == "tls"
    assert tls.resolve_protocol("tls", 25) == "tls"


def test_ssh_ziel_prueft_per_starttls(tmp_path, monkeypatch):
    from certpilot.modules.common.ssh_target import SshTargetBase
    from certpilot.modules.base import ModuleContext, ModuleKind
    from certpilot.modules.registry import get_registry
    from certpilot.testing import LocalHost

    host = LocalHost()
    monkeypatch.setattr(SshTargetBase, "connect", lambda self, learn_host_key=False: host)
    cls = get_registry().get(ModuleKind.TARGET, "linux_ssh")
    m = cls(cls.Config(host="mail.example.org", use_sudo=False), ModuleContext("Test", tmp_path))
    bundle = make_test_bundle()
    server = TlsTestServer(bundle, tmp_path, starttls="smtp")
    try:
        a = cls.Assignment(directory=str(tmp_path / "ssl"), verify_host="127.0.0.1", verify_port=server.port,
                           verify_protocol="smtp")
        assert m.deploy(bundle, a).ok
        result = m.verify(bundle, a)
        assert result.ok and "SMTP/STARTTLS" in result.message
    finally:
        server.close()


def test_starttls_frist_und_zeilengrenze():
    """B5: Ein tröpfelnder oder endlos redender Server hält die Prüfung nicht auf."""
    import socket
    import time

    import pytest

    from certpilot.modules.common.tls import StartTlsError, _Lines

    a, b = socket.socketpair()
    with a, b:
        a.settimeout(10)
        io = _Lines(a, deadline=0.3)
        b.sendall(b"220-x")  # Zeile wird nie fertig
        start = time.monotonic()
        with pytest.raises(StartTlsError, match="Zeitlimit"):
            io.reply()
        assert time.monotonic() - start < 2

    a, b = socket.socketpair()
    with a, b:
        a.settimeout(10)
        b.sendall(b"250-weiter\r\n" * 200)
        with pytest.raises(StartTlsError, match="Zu viele"):
            _Lines(a).reply()
