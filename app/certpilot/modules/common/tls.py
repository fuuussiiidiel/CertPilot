"""Prüfung per TLS: liefert ein Dienst wirklich das erwartete Zertifikat aus?

Wird nach jeder Verteilung und bei der regelmäßigen Prüfung aufgerufen.
Verglichen wird der SHA-256-Fingerprint des ausgelieferten Zertifikats mit dem
verteilten. Die Vertrauenskette wird dabei bewusst nicht geprüft: auch
Testzertifikate von Let's Encrypt (Staging) oder interne Zertifikate sollen
sich prüfen lassen.

Neben direktem TLS (HTTPS, IMAPS, SMTPS …) beherrscht die Prüfung STARTTLS für
SMTP, IMAP, POP3 und FTP: erst unverschlüsselt verbinden, dann auf TLS
umschalten. „auto“ wählt das Protokoll nach dem Port.
"""

import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from certpilot.modules.base import Result


Protocol = Literal["auto", "tls", "smtp", "imap", "pop3", "ftp"]

# Für das Feld „Prüfen: Protokoll“ in den Zuweisungen der Zielmodule
PROTOCOL_CHOICES = {
    "auto": "Automatisch nach Port",
    "tls": "TLS direkt (HTTPS, IMAPS, SMTPS …)",
    "smtp": "SMTP mit STARTTLS",
    "imap": "IMAP mit STARTTLS",
    "pop3": "POP3 mit STARTTLS",
    "ftp": "FTP mit AUTH TLS",
}
PROTOCOL_HELP = ("Automatisch: STARTTLS bei Port 25 und 587 (SMTP), 143 (IMAP), 110 (POP3) und 21 (FTP), "
                 "sonst TLS direkt.")
STARTTLS_PORTS = {25: "smtp", 587: "smtp", 143: "imap", 110: "pop3", 21: "ftp"}
LABELS = {"smtp": "SMTP/STARTTLS", "imap": "IMAP/STARTTLS", "pop3": "POP3/STARTTLS", "ftp": "FTP/AUTH TLS"}


class StartTlsError(OSError):
    """Der Server hat das Umschalten auf TLS abgelehnt oder nicht verstanden."""


def resolve_protocol(protocol: str, port: int) -> str:
    if protocol == "auto":
        return STARTTLS_PORTS.get(port, "tls")
    return protocol


STARTTLS_DEADLINE = 30.0  # Sekunden für die ganze Aushandlung, egal wie langsam der Server tröpfelt
MAX_REPLY_LINES = 100


class _Lines:
    """Liest Antwortzeilen vom noch unverschlüsselten Socket, ohne über das Zeilenende hinaus zu lesen.

    Begrenzt die Aushandlung insgesamt (Frist) und die Zahl der Zeilen: Ein Server, der
    Byte für Byte oder endlos Zeilen schickt, hält die Prüfung so nicht auf.
    """

    def __init__(self, sock: socket.socket, deadline: float = STARTTLS_DEADLINE, max_lines: int = MAX_REPLY_LINES):
        self.sock = sock
        self.base_timeout = sock.gettimeout()
        self.deadline = time.monotonic() + deadline
        self.lines_left = max_lines

    def _recv(self) -> bytes:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise StartTlsError("Zeitlimit für STARTTLS überschritten")
        self.sock.settimeout(remaining if self.base_timeout is None else min(self.base_timeout, remaining))
        try:
            return self.sock.recv(1)
        except TimeoutError:
            raise StartTlsError("Zeitlimit für STARTTLS überschritten") from None

    def line(self) -> str:
        self.lines_left -= 1
        if self.lines_left < 0:
            raise StartTlsError("Zu viele Antwortzeilen")
        data = bytearray()
        while not data.endswith(b"\n"):
            chunk = self._recv()
            if not chunk:
                raise StartTlsError("Verbindung vom Server beendet")
            data += chunk
            if len(data) > 4096:
                raise StartTlsError("Antwortzeile zu lang")
        return data.decode("utf-8", "replace").rstrip("\r\n")

    def restore(self) -> None:
        self.sock.settimeout(self.base_timeout)

    def reply(self) -> str:
        """Mehrzeilige Antwort im SMTP/FTP-Stil (\"250-…\" … \"250 …\"); gibt die letzte Zeile zurück."""
        while True:
            text = self.line()
            if len(text) < 4 or text[3] != "-":
                return text

    def send(self, text: str) -> None:
        self.sock.sendall(text.encode() + b"\r\n")


def _expect(answer: str, prefix: str, what: str) -> None:
    if not answer.startswith(prefix):
        raise StartTlsError(f"{what}: {answer or 'keine Antwort'}")


def _starttls(sock: socket.socket, protocol: str) -> None:
    """Handelt STARTTLS aus; danach kann TLS auf demselben Socket beginnen."""
    io = _Lines(sock)
    if protocol == "smtp":
        _expect(io.reply(), "220", "Unerwartete Begrüßung des Mailservers")
        io.send("EHLO certpilot.invalid")
        _expect(io.reply(), "250", "EHLO abgelehnt")
        io.send("STARTTLS")
        _expect(io.reply(), "220", "Server bietet kein STARTTLS an")
    elif protocol == "imap":
        _expect(io.line(), "* OK", "Unerwartete Begrüßung des IMAP-Servers")
        io.send("a1 STARTTLS")
        while (answer := io.line()).startswith("*"):
            pass
        _expect(answer, "a1 OK", "Server bietet kein STARTTLS an")
    elif protocol == "pop3":
        _expect(io.line(), "+OK", "Unerwartete Begrüßung des POP3-Servers")
        io.send("STLS")
        _expect(io.line(), "+OK", "Server bietet kein STLS an")
    elif protocol == "ftp":
        _expect(io.reply(), "220", "Unerwartete Begrüßung des FTP-Servers")
        io.send("AUTH TLS")
        _expect(io.reply(), "234", "Server bietet kein AUTH TLS an")
    else:
        raise ValueError(f"Unbekanntes Protokoll: {protocol}")
    io.restore()


def fetch_certificate(host: str, port: int, servername: str | None = None, timeout: float = 10,
                      protocol: str = "tls") -> x509.Certificate:
    """Baut eine TLS-Verbindung auf (bei Bedarf per STARTTLS) und gibt das Zertifikat des Servers zurück."""
    protocol = resolve_protocol(protocol, port)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=timeout) as sock:
        if protocol != "tls":
            _starttls(sock, protocol)
        with context.wrap_socket(sock, server_hostname=servername or host) as tls:
            der = tls.getpeercert(binary_form=True)
    return x509.load_der_x509_certificate(der)


def split_address(host: str, port: int) -> tuple[str, int]:
    """Erlaubt im Feld „Adresse“ auch eine URL oder „Name:Port“.

    „https://app.example.org:8443/pfad“ wird zu („app.example.org“, 8443). Ein Port in
    der Adresse geht vor dem Port-Feld. Reine IPv6-Adressen bleiben unverändert.
    """
    text = host.strip()
    if "://" not in text and "/" not in text and text.count(":") != 1:
        return text, port
    parts = urlsplit(text if "://" in text else "//" + text)
    try:
        explicit = parts.port
    except ValueError:
        explicit = None
    return (parts.hostname or text), (explicit or port)


def check_served_certificate(host: str, port: int, expected_fingerprint: str, servername: str | None = None,
                             attempts: int = 5, delay: float = 2.0, protocol: str = "auto") -> Result:
    """Fragt mehrmals ab (ein Dienst braucht nach dem Neuladen oft einen Moment)."""
    host, port = split_address(host, port)
    resolved = resolve_protocol(protocol, port)
    target = (f"{host}:{port}" + (f" ({LABELS[resolved]})" if resolved in LABELS else "")
              + (f" (Servername {servername})" if servername and servername != host else ""))
    last = ""
    for attempt in range(attempts):
        if attempt:
            time.sleep(delay)
        try:
            cert = fetch_certificate(host, port, servername, protocol=resolved)
        except StartTlsError as exc:
            last = f"STARTTLS fehlgeschlagen: {exc}"
            continue
        except (OSError, ValueError) as exc:
            last = f"keine TLS-Verbindung: {exc}"
            continue
        fingerprint = cert.fingerprint(hashes.SHA256()).hex().upper()
        if fingerprint == expected_fingerprint.upper():
            return Result(True, f"{target} liefert das neue Zertifikat aus.",
                          [f"SHA-256 {fingerprint}", f"gültig bis {cert.not_valid_after_utc:%d.%m.%Y}"])
        expired = cert.not_valid_after_utc < datetime.now(timezone.utc)
        last = (f"liefert ein anderes Zertifikat aus (SHA-256 {fingerprint[:16]}…, gültig bis "
                f"{cert.not_valid_after_utc:%d.%m.%Y}{', abgelaufen' if expired else ''})")
    return Result(False, f"Prüfung fehlgeschlagen: {target} {last}.")
