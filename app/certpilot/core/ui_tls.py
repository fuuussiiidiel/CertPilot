"""HTTPS-Zertifikat für die Weboberfläche von CertPilot selbst.

CertPilot spricht ausschließlich HTTPS. Beim Start wird geprüft, ob unter
<data>/tls/ ein Zertifikat liegt:

- Fehlt es, wird ein selbstsigniertes Zertifikat erzeugt.
- Ein selbst erzeugtes Zertifikat wird erneuert, wenn es bald abläuft oder
  sich die konfigurierten Namen (CERTPILOT_UI_HOSTNAMES) geändert haben.
- Ein eigenes Zertifikat (z. B. von Hand hineinkopiert) wird nie verändert.
  Erkennungsmerkmal der selbst erzeugten: Organisation MARKER_ORGANIZATION.
"""

import ipaddress
import os
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certpilot.db.base import utcnow

CERT_FILE = "ui.crt"
KEY_FILE = "ui.key"
MARKER_ORGANIZATION = "CertPilot (selbstsigniert)"
VALID_DAYS = 825  # Höchstwert, den Apple-Geräte noch akzeptieren
RENEW_BEFORE_DAYS = 30
# Immer enthalten, damit Aufrufe auf dem Host selbst (und der Healthcheck) passen.
DEFAULT_NAMES = ("localhost", "127.0.0.1")


@dataclass(frozen=True)
class UiCertInfo:
    path: Path
    not_after: datetime
    fingerprint_sha256: str  # Doppelpunkt-getrennt, wie im Browser angezeigt
    names: tuple[str, ...]
    self_signed_by_certpilot: bool


def parse_names(raw: str) -> list[str]:
    """Kommagetrennte Liste aus der Einstellung CERTPILOT_UI_HOSTNAMES, plus Standardnamen."""
    names = list(DEFAULT_NAMES)
    for item in raw.split(","):
        item = item.strip()
        if item and item not in names:
            names.append(item)
    return names


def _san_entry(name: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(name))
    except ValueError:
        return x509.DNSName(name)


def generate_self_signed(names: list[str], now: datetime | None = None) -> tuple[bytes, bytes]:
    """Erzeugt Schlüssel (EC P-256) und selbstsigniertes Zertifikat, beides als PEM."""
    now = now or utcnow()
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([
        # Allgemeiner Name: der erste selbst konfigurierte Name, sonst localhost.
        x509.NameAttribute(NameOID.COMMON_NAME, next((n for n in names if n not in DEFAULT_NAMES), names[0])),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, MARKER_ORGANIZATION),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=VALID_DAYS))
        .add_extension(x509.SubjectAlternativeName([_san_entry(n) for n in names]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def read_info(cert_path: Path) -> UiCertInfo:
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = tuple(str(v) for v in san.get_values_for_type(x509.DNSName)) + tuple(
            str(v) for v in san.get_values_for_type(x509.IPAddress)
        )
    except x509.ExtensionNotFound:
        names = ()
    orgs = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)]
    fingerprint = cert.fingerprint(hashes.SHA256()).hex().upper()
    return UiCertInfo(
        path=cert_path,
        not_after=cert.not_valid_after_utc,
        fingerprint_sha256=":".join(fingerprint[i:i + 2] for i in range(0, len(fingerprint), 2)),
        names=names,
        self_signed_by_certpilot=MARKER_ORGANIZATION in orgs,
    )


def _write_private(path: Path, data: bytes) -> None:
    """Datei so anlegen, dass sie von Anfang an nur für den Eigentümer lesbar ist."""
    tmp = path.with_suffix(path.suffix + ".neu")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)  # atomar: nie eine halb geschriebene Datei


def ensure_ui_certificate(tls_dir: Path, names: list[str], now: datetime | None = None) -> tuple[UiCertInfo, str]:
    """Stellt sicher, dass ein brauchbares Zertifikat da ist.

    Gibt die Zertifikatsdaten und eine kurze Beschreibung zurück, was passiert ist.
    """
    now = now or utcnow()
    tls_dir.mkdir(mode=0o700, exist_ok=True)
    cert_path, key_path = tls_dir / CERT_FILE, tls_dir / KEY_FILE

    reason = None
    if not cert_path.exists() or not key_path.exists():
        reason = "kein Zertifikat vorhanden"
    else:
        info = read_info(cert_path)
        if not info.self_signed_by_certpilot:
            return info, "eigenes Zertifikat wird verwendet"
        if info.not_after - now < timedelta(days=RENEW_BEFORE_DAYS):
            reason = "Zertifikat läuft bald ab"
        elif set(info.names) != set(names):
            reason = "Namen in CERTPILOT_UI_HOSTNAMES haben sich geändert"

    if reason is None:
        return info, "vorhandenes selbstsigniertes Zertifikat wird verwendet"

    cert_pem, key_pem = generate_self_signed(names, now)
    _write_private(key_path, key_pem)
    _write_private(cert_path, cert_pem)
    return read_info(cert_path), f"neues selbstsigniertes Zertifikat erzeugt ({reason})"
