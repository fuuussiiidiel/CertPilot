"""Verwaltung der Zertifikate: anlegen, Versionen speichern, importieren, Fälligkeit.

Die Ausstellung über Let's Encrypt steht in core/acme.py (Aufruf von lego)
und core/issuing.py (Ablauf mit Protokoll). Hier liegt alles, was ohne
Netzwerk auskommt und deshalb gut testbar ist.

Ablage:
  - Datenbank: Metadaten, Zertifikat, Kette und der private Schlüssel
    (verschlüsselt). Die Datenbank ist die maßgebliche Quelle.
  - /certs/<ordner>/<zeitstempel>-v<id>/: jede Version zusätzlich als Dateien
    (nur für den Eigentümer lesbar), dazu der Verweis „aktuell“ auf die
    neueste Version. Praktisch zum Nachsehen und als zweite Sicherung.
"""

import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from sqlalchemy import select
from sqlalchemy.orm import Session

from certpilot.core.app_settings import AppSettings
from certpilot.core.bundle import CertificateBundle
from certpilot.core.crypto import SecretBox
from certpilot.db.models import Certificate, CertificateVersion
from certpilot.modules.common.files import write_private
from certpilot.settings import get_settings

# Schlüsseltypen, die lego unterstützt (Option --key-type), mit Anzeigenamen.
KEY_TYPES = {
    "ec256": "ECDSA P-256 (empfohlen, modern und schnell)",
    "ec384": "ECDSA P-384",
    "rsa2048": "RSA 2048 Bit (für ältere Systeme)",
    "rsa3072": "RSA 3072 Bit",
    "rsa4096": "RSA 4096 Bit",
}

MAX_DOMAINS = 100  # Obergrenze von Let's Encrypt je Zertifikat
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")
# Nach so langer Zeit wird eine fehlgeschlagene automatische Erneuerung erneut versucht.
RETRY_AFTER = timedelta(hours=6)


class CertificateError(Exception):
    """Fehler, der so in der Oberfläche angezeigt werden darf."""


# --- Domains ---------------------------------------------------------------

def normalize_domain(raw: str) -> str:
    """Prüft einen Domainnamen und gibt ihn in Kleinbuchstaben (Punycode) zurück.

    Erlaubt sind normale Namen (www.example.org) und Wildcards ganz vorne
    (*.example.org). Umlaut-Domains werden in Punycode umgewandelt.
    """
    name = raw.strip().lower().rstrip(".")
    wildcard = name.startswith("*.")
    if wildcard:
        name = name[2:]
    try:
        ascii_name = name.encode("idna").decode("ascii")
    except UnicodeError:
        raise CertificateError(f"„{raw.strip()}“ ist kein gültiger Domainname.") from None
    labels = ascii_name.split(".")
    if (len(labels) < 2 or not all(_LABEL.match(label) for label in labels)
            or labels[-1].isdigit() or len(ascii_name) > 253):
        raise CertificateError(f"„{raw.strip()}“ ist kein gültiger Domainname.")
    return ("*." if wildcard else "") + ascii_name


def parse_domains(text: str) -> list[str]:
    """Domains aus einem Textfeld (eine pro Zeile, auch Komma oder Leerzeichen getrennt)."""
    result: list[str] = []
    for part in re.split(r"[\s,;]+", text):
        if not part:
            continue
        domain = normalize_domain(part)
        if domain not in result:
            result.append(domain)
    if not result:
        raise CertificateError("Bitte mindestens eine Domain angeben.")
    if len(result) > MAX_DOMAINS:
        raise CertificateError(f"Höchstens {MAX_DOMAINS} Domains je Zertifikat.")
    return result


# --- Anlegen und Ändern ----------------------------------------------------

def _slug(text: str) -> str:
    text = text.lower().replace("*", "wildcard")
    for a, b in (("ä", "ae"), ("ö", "oe"), ("ü", "ue"), ("ß", "ss")):
        text = text.replace(a, b)
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-")[:60] or "zertifikat"


def unique_folder(db: Session, name: str) -> str:
    """Ordnername unter /certs, abgeleitet aus dem Namen, eindeutig."""
    base = _slug(name)
    folder, counter = base, 2
    while db.scalar(select(Certificate).where(Certificate.folder == folder)) is not None:
        folder, counter = f"{base}-{counter}", counter + 1
    return folder


def check_name(db: Session, name: str, current: Certificate | None = None) -> str:
    name = name.strip()
    if not name:
        raise CertificateError("Der Name darf nicht leer sein.")
    if len(name) > 100:
        raise CertificateError("Der Name ist zu lang (höchstens 100 Zeichen).")
    other = db.scalar(select(Certificate).where(Certificate.name == name))
    if other is not None and other is not current:
        raise CertificateError(f"Es gibt bereits ein Zertifikat mit dem Namen „{name}“.")
    return name


def list_certificates(db: Session) -> list[Certificate]:
    return list(db.scalars(select(Certificate).order_by(Certificate.name)))


def certificates_using_dns(db: Session, instance_id: int) -> list[Certificate]:
    return list(db.scalars(select(Certificate).where(Certificate.dns_instance_id == instance_id)))


# --- Zertifikatsdaten einlesen ---------------------------------------------

def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def _public_der(obj) -> bytes:
    return obj.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _load_certs(data: bytes) -> list[x509.Certificate]:
    if b"-----BEGIN" in data:
        try:
            return x509.load_pem_x509_certificates(data)
        except ValueError:
            raise CertificateError("Die Zertifikatsdatei enthält kein lesbares PEM-Zertifikat.") from None
    try:
        return [x509.load_der_x509_certificate(data)]
    except ValueError:
        raise CertificateError("Die Zertifikatsdatei ist weder PEM noch DER.") from None


def _load_key(data: bytes, password: str):
    pw = password.encode() if password else None
    loaders = (serialization.load_pem_private_key,) if b"-----BEGIN" in data else (
        serialization.load_der_private_key,)
    for loader in loaders:
        try:
            return loader(data, password=pw)
        except TypeError:
            raise CertificateError(
                "Der Schlüssel ist mit einem Passwort geschützt. Bitte das Passwort angeben.") from None
        except ValueError:
            pass
    raise CertificateError("Der private Schlüssel ist nicht lesbar (oder das Passwort ist falsch).")


def build_bundle(key, certs: list[x509.Certificate]) -> CertificateBundle:
    """Ordnet Schlüssel und Zertifikate: Blatt-Zertifikat = das zum Schlüssel passende."""
    key_der = _public_der(key)
    leaf = next((c for c in certs if _public_der(c) == key_der), None)
    if leaf is None:
        raise CertificateError("Der private Schlüssel passt zu keinem der Zertifikate.")
    chain = [c for c in certs if c is not leaf]
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption()).decode()
    return CertificateBundle(cert_pem=_pem(leaf), key_pem=key_pem, chain_pem="".join(_pem(c) for c in chain))


def bundle_from_files(cert_data: bytes, key_data: bytes, chain_data: bytes = b"", password: str = "") -> CertificateBundle:
    """Import aus einzelnen Dateien (PEM oder DER). Die Zertifikatsdatei darf die Kette schon enthalten."""
    if not cert_data.strip() or not key_data.strip():
        raise CertificateError("Bitte Zertifikat und privaten Schlüssel hochladen.")
    certs = _load_certs(cert_data)
    if chain_data.strip():
        known = {c.fingerprint(hashes.SHA256()) for c in certs}
        certs += [c for c in _load_certs(chain_data) if c.fingerprint(hashes.SHA256()) not in known]
    return build_bundle(_load_key(key_data, password), certs)


def bundle_from_pkcs12(data: bytes, password: str) -> CertificateBundle:
    """Import aus einer PKCS#12-Datei (.pfx/.p12)."""
    try:
        key, cert, extra = pkcs12.load_key_and_certificates(data, password.encode() if password else None)
    except ValueError:
        raise CertificateError("Die PFX-Datei ist nicht lesbar oder das Passwort ist falsch.") from None
    if key is None or cert is None:
        raise CertificateError("Die PFX-Datei enthält keinen privaten Schlüssel oder kein Zertifikat.")
    return build_bundle(key, [cert, *extra])


# --- Versionen -------------------------------------------------------------

def _issuer_text(cert: x509.Certificate) -> str:
    attrs = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME) or \
        cert.issuer.get_attributes_for_oid(x509.NameOID.ORGANIZATION_NAME)
    return (str(attrs[0].value) if attrs else cert.issuer.rfc4514_string())[:255]


def add_version(db: Session, certificate: Certificate, bundle: CertificateBundle, origin: str,
                box: SecretBox) -> CertificateVersion:
    """Speichert eine neue Version (Datenbank + Dateiablage). Committet nicht."""
    cert = bundle.certificate()
    version = CertificateVersion(
        origin=origin,
        names=bundle.names,
        serial=format(cert.serial_number, "X"),
        issuer=_issuer_text(cert),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        fingerprint_sha256=bundle.fingerprint_sha256,
        cert_pem=bundle.cert_pem,
        chain_pem=bundle.chain_pem,
        key_pem_encrypted=box.encrypt(bundle.key_pem),
    )
    certificate.versions.insert(0, version)
    db.flush()  # vergibt version.id für den Ordnernamen
    write_archive(certificate, version, bundle)
    return version


def version_bundle(version: CertificateVersion, box: SecretBox) -> CertificateBundle:
    return CertificateBundle(cert_pem=version.cert_pem, chain_pem=version.chain_pem,
                             key_pem=box.decrypt(version.key_pem_encrypted))


def archive_dir(certificate: Certificate) -> Path:
    return get_settings().certs_dir / certificate.folder


def write_archive(certificate: Certificate, version: CertificateVersion, bundle: CertificateBundle) -> Path:
    """Schreibt die Version als Dateien und setzt den Verweis „aktuell“."""
    base = archive_dir(certificate)
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    target = base / f"{version.created_at.astimezone(timezone.utc):%Y%m%d-%H%M%S}-v{version.id}"
    target.mkdir(exist_ok=True, mode=0o700)
    write_private(target / "cert.pem", bundle.cert_pem.encode())
    write_private(target / "chain.pem", bundle.chain_pem.encode())
    write_private(target / "fullchain.pem", bundle.fullchain_pem.encode())
    write_private(target / "privkey.pem", bundle.key_pem.encode())
    link, tmp = base / "aktuell", base / ".aktuell.neu"
    if tmp.is_symlink() or tmp.exists():
        tmp.unlink()
    os.symlink(target.name, tmp)  # relativer Verweis, funktioniert auch auf dem Host
    os.replace(tmp, link)
    return target


def remove_archive(certificate: Certificate) -> None:
    path = archive_dir(certificate)
    if path.is_dir():
        shutil.rmtree(path)


# --- Fälligkeit ------------------------------------------------------------

def days_left(version: CertificateVersion | None, now: datetime | None = None) -> int | None:
    if version is None:
        return None
    now = now or datetime.now(timezone.utc)
    return (version.not_after - now).days


def renewal_reason(certificate: Certificate, settings: AppSettings, now: datetime | None = None) -> str | None:
    """Warum dieses Zertifikat (neu) ausgestellt werden sollte – oder None, wenn nicht nötig."""
    if certificate.source != "acme":
        return None
    current = certificate.current
    if current is None:
        return "noch nicht ausgestellt"
    if current.origin != f"acme-{settings.acme_server}":
        return "Let's-Encrypt-Umgebung wurde gewechselt"
    if set(current.names) != set(certificate.domains):
        return "Domains wurden geändert"
    left = days_left(current, now)
    if left is not None and left <= settings.renew_days_before:
        return f"läuft in {left} Tagen ab"
    return None


@dataclass
class DueEntry:
    certificate: Certificate
    reason: str


def due_for_renewal(db: Session, settings: AppSettings, now: datetime | None = None) -> list[DueEntry]:
    """Zertifikate, die der Planer automatisch erneuern soll.

    Nach einem Fehlschlag wird frühestens nach RETRY_AFTER erneut versucht,
    damit ein dauerhafter Fehler nicht ständig Anfragen an Let's Encrypt auslöst.
    """
    now = now or datetime.now(timezone.utc)
    result = []
    for cert in list_certificates(db):
        if not cert.auto_renew:
            continue
        reason = renewal_reason(cert, settings, now)
        if reason is None:
            continue
        if cert.last_error and cert.last_attempt_at and now - cert.last_attempt_at < RETRY_AFTER:
            continue
        result.append(DueEntry(cert, reason))
    return result
