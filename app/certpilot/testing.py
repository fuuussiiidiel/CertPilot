"""Hilfen für Tests von Kern und Modulen (werden im Betrieb nicht benutzt).

make_test_bundle() erzeugt eine kleine Test-CA und ein damit signiertes
Zertifikat – so können Module ohne echtes Let's-Encrypt-Zertifikat getestet
werden.
"""

from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certpilot.core.bundle import CertificateBundle


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def make_test_bundle(names: tuple[str, ...] = ("*.example.org", "example.org"), days: int = 90) -> CertificateBundle:
    now = datetime.now(timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CertPilot Test-CA")])
    ca = (
        x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
        .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    key = ec.generate_private_key(ec.SECP256R1())
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])]))
        .issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(days=days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    return CertificateBundle(cert_pem=_pem(leaf), key_pem=key_pem, chain_pem=_pem(ca))


class LocalHost:
    """Ersatz für SshHost in Tests: dieselbe Schnittstelle, aber auf dem lokalen Rechner.

    Befehle laufen über die lokale Shell, Dateien werden direkt geschrieben.
    commands sammelt alle ausgeführten Befehle.
    """

    host_key_fingerprint = "SHA256:test"
    new_host_key = False

    def __init__(self):
        self.commands: list[str] = []

    def run(self, command: str, timeout: int = 120) -> tuple[int, str]:
        import subprocess

        self.commands.append(command)
        proc = subprocess.run(command, shell=True, capture_output=True, text=True, timeout=timeout)
        return proc.returncode, (proc.stdout + proc.stderr).strip()

    def read_file(self, path: str):
        import os
        import stat

        if not os.path.exists(path):
            return None
        with open(path, "rb") as f:
            return f.read(), stat.S_IMODE(os.stat(path).st_mode)

    def write_file(self, path: str, data: bytes, mode: int, group: str = "") -> None:
        import os

        from certpilot.modules.common.ssh import RemoteError

        if not os.path.isdir(os.path.dirname(path)):
            raise RemoteError(f"Ordner {os.path.dirname(path)} existiert nicht.")
        tmp = os.path.join(os.path.dirname(path), f".{os.path.basename(path)}.certpilot-neu")
        with open(tmp, "wb") as f:
            f.write(data)
        os.chmod(tmp, mode)
        os.replace(tmp, path)

    def remove(self, path: str) -> None:
        import os

        if os.path.exists(path):
            os.remove(path)

    def dir_exists(self, path: str) -> bool:
        import os

        return os.path.isdir(path)

    def list_dir(self, path: str):
        import os

        from certpilot.modules.common.ssh import RemoteError

        if not os.path.exists(path):
            return None
        if not os.path.isdir(path):
            raise RemoteError(f"{path} ist kein Ordner.")
        return sorted(os.listdir(path))

    def make_dir(self, path: str, mode: int, group: str = "") -> None:
        import os

        from certpilot.modules.common.ssh import RemoteError

        try:
            os.mkdir(path, mode)
        except PermissionError:
            raise RemoteError(f"Ordner {path} konnte nicht angelegt werden: keine Schreibrechte in "
                              f"{os.path.dirname(path)}.") from None
        os.chmod(path, mode)

    def remove_dir(self, path: str) -> None:
        import os

        if os.path.exists(path):
            os.rmdir(path)

    def close(self) -> None:
        pass

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


class TlsTestServer:
    """Kleiner TLS-Server in einem Thread, der ein bestimmtes Zertifikat ausliefert (für Prüfungstests).

    starttls: "smtp", "imap", "pop3" oder "ftp" spielt vor dem TLS-Handschlag den
    unverschlüsselten Teil des Protokolls; refuse=True lehnt das Umschalten ab.
    """

    # (Begrüßung, erwarteter Befehl → Antwort …, Zusage) je Protokoll
    DIALOGS = {
        "smtp": ("220-mail.example.org ESMTP\r\n220 bereit\r\n",
                 {"EHLO": "250-mail.example.org\r\n250-STARTTLS\r\n250 SIZE 1000\r\n"},
                 "STARTTLS", "220 los\r\n", "502 nicht verfügbar\r\n"),
        "imap": ("* OK IMAP bereit\r\n", {}, "a1 STARTTLS", "a1 OK Begin TLS\r\n", "a1 BAD unbekannt\r\n"),
        "pop3": ("+OK POP3 bereit\r\n", {}, "STLS", "+OK los\r\n", "-ERR unbekannt\r\n"),
        "ftp": ("220 FTP bereit\r\n", {}, "AUTH TLS", "234 los\r\n", "500 unbekannt\r\n"),
    }

    def __init__(self, bundle: CertificateBundle, tmp_dir, starttls: str | None = None, refuse: bool = False):
        self.starttls, self.refuse = starttls, refuse
        import socket
        import ssl
        import threading
        from pathlib import Path

        cert_file, key_file = Path(tmp_dir) / "tls-test.crt", Path(tmp_dir) / "tls-test.key"
        cert_file.write_text(bundle.fullchain_pem)
        key_file.write_text(bundle.key_pem)
        self._context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._context.load_cert_chain(cert_file, key_file)
        self._sock = socket.socket()
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(5)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        import socket
        import ssl

        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except (socket.timeout, OSError):
                continue
            try:
                conn.settimeout(2)
                if self.starttls and not self._dialog(conn):
                    conn.close()
                    continue
                with self._context.wrap_socket(conn, server_side=True):
                    pass
            except (ssl.SSLError, OSError):
                pass

    def _dialog(self, conn) -> bool:
        greeting, replies, command, accept, reject = self.DIALOGS[self.starttls]
        conn.sendall(greeting.encode())
        reader = conn.makefile("rb", buffering=0)
        while True:
            line = reader.readline().decode("utf-8", "replace").strip()
            if not line:
                return False
            if line.upper() == command.upper():
                conn.sendall((reject if self.refuse else accept).encode())
                return not self.refuse
            word = line.split()[0].upper()
            conn.sendall(replies.get(word, "500 ?\r\n").encode())

    def close(self):
        self._stop.set()
        self._thread.join(timeout=2)
        self._sock.close()
