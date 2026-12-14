"""Tests für core/certificates.py: Domains, Import, Versionen, Dateiablage, Fälligkeit."""

import os
import stat
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from certpilot.core import certificates as c
from certpilot.core.app_settings import AppSettings
from certpilot.core.certificates import CertificateError
from certpilot.core.crypto import SecretBox
from certpilot.db.models import Certificate
from certpilot.settings import get_settings
from certpilot.testing import make_test_bundle

BOX = SecretBox("k" * 64)


# --- Domains ---

@pytest.mark.parametrize("raw, expected", [
    ("Example.ORG", "example.org"),
    ("*.example.org", "*.example.org"),
    ("www.example.org.", "www.example.org"),
    ("müller.de", "xn--mller-kva.de"),
])
def test_domain_normalisierung(raw, expected):
    assert c.normalize_domain(raw) == expected


@pytest.mark.parametrize("raw", ["example", "*.*.example.org", "ex ample.org", "a.*.example.org",
                                 "-x.example.org", "example.123", "x_y.example.org"])
def test_ungueltige_domains(raw):
    with pytest.raises(CertificateError):
        c.normalize_domain(raw)


def test_domains_aus_textfeld():
    assert c.parse_domains("*.example.org\nexample.org, example.org\n\n") == ["*.example.org", "example.org"]
    with pytest.raises(CertificateError):
        c.parse_domains("  \n ")


# --- Import ---

def _pem_key(bundle, password=None):
    key = bundle.private_key()
    enc = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, enc)


def test_import_pem_einzeln():
    b = make_test_bundle()
    result = c.bundle_from_files(b.cert_pem.encode(), _pem_key(b), b.chain_pem.encode())
    assert result.fingerprint_sha256 == b.fingerprint_sha256
    assert result.chain_pem == b.chain_pem
    assert "BEGIN PRIVATE KEY" in result.key_pem  # immer PKCS#8


def test_import_fullchain_in_beliebiger_reihenfolge():
    b = make_test_bundle()
    # Kette zuerst, Blatt danach: das Blatt wird über den Schlüssel erkannt
    result = c.bundle_from_files((b.chain_pem + b.cert_pem).encode(), b.key_pem.encode())
    assert result.fingerprint_sha256 == b.fingerprint_sha256
    assert result.chain_pem == b.chain_pem


def test_import_der():
    b = make_test_bundle()
    cert_der = b.certificate().public_bytes(serialization.Encoding.DER)
    key_der = b.private_key().private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption())
    assert c.bundle_from_files(cert_der, key_der).fingerprint_sha256 == b.fingerprint_sha256


def test_import_verschluesselter_schluessel():
    b = make_test_bundle()
    with pytest.raises(CertificateError, match="Passwort"):
        c.bundle_from_files(b.cert_pem.encode(), _pem_key(b, b"geheim"))
    assert c.bundle_from_files(b.cert_pem.encode(), _pem_key(b, b"geheim"), password="geheim")


def test_import_falscher_schluessel():
    a, b = make_test_bundle(), make_test_bundle()
    with pytest.raises(CertificateError, match="passt zu keinem"):
        c.bundle_from_files(a.cert_pem.encode(), b.key_pem.encode())


def test_import_unlesbar():
    with pytest.raises(CertificateError):
        c.bundle_from_files(b"kein zertifikat", b"kein schluessel")
    with pytest.raises(CertificateError):
        c.bundle_from_files(b"", b"")


def test_import_pkcs12():
    b = make_test_bundle()
    data = pkcs12.serialize_key_and_certificates(
        b"x", b.private_key(), b.certificate(), b.chain(), serialization.BestAvailableEncryption(b"pw"))
    result = c.bundle_from_pkcs12(data, "pw")
    assert result.fingerprint_sha256 == b.fingerprint_sha256 and result.chain_pem == b.chain_pem
    with pytest.raises(CertificateError, match="Passwort"):
        c.bundle_from_pkcs12(data, "falsch")


# --- Versionen und Ablage ---

def _cert(db, name="Wildcard", domains=("*.example.org", "example.org")) -> Certificate:
    cert = Certificate(name=name, source="acme", domains=list(domains), key_type="ec256", auto_renew=True,
                       folder=c.unique_folder(db, name))
    db.add(cert)
    db.flush()
    return cert


def test_version_wird_verschluesselt_und_abgelegt(db):
    cert = _cert(db)
    bundle = make_test_bundle()
    version = c.add_version(db, cert, bundle, "acme-staging", BOX)
    db.commit()
    assert cert.current is version
    assert version.key_pem_encrypted.startswith("v1:") and "PRIVATE" not in version.key_pem_encrypted
    assert c.version_bundle(version, BOX).key_pem == bundle.key_pem
    assert version.names == ["*.example.org", "example.org"]

    base = get_settings().certs_dir / cert.folder
    current = base / "aktuell"
    assert current.is_symlink() and not os.readlink(current).startswith("/")
    assert (current / "fullchain.pem").read_text() == bundle.fullchain_pem
    for name in ("cert.pem", "chain.pem", "fullchain.pem", "privkey.pem"):
        assert stat.S_IMODE((current / name).stat().st_mode) == 0o600
    assert stat.S_IMODE(base.stat().st_mode) == 0o700

    second = c.add_version(db, cert, make_test_bundle(), "acme-staging", BOX)
    db.commit()
    assert cert.current is second and len(cert.versions) == 2
    assert os.readlink(current).endswith(f"-v{second.id}")
    c.remove_archive(cert)
    assert not base.exists()


def test_ordnernamen_eindeutig(db):
    _cert(db, "Wildcard *.example.org")
    assert c.unique_folder(db, "Wildcard *.example.org") == "wildcard-wildcard-example-org-2"
    assert c.unique_folder(db, "Größe") == "groesse"


def test_name_pruefung(db):
    cert = _cert(db, "A")
    with pytest.raises(CertificateError):
        c.check_name(db, "A")
    assert c.check_name(db, " A ", cert) == "A"
    with pytest.raises(CertificateError):
        c.check_name(db, "  ")


# --- Fälligkeit ---

def test_faelligkeit(db):
    settings = AppSettings(acme_server="staging", renew_days_before=30)
    now = datetime.now(timezone.utc)
    cert = _cert(db)
    assert c.renewal_reason(cert, settings) == "noch nicht ausgestellt"

    c.add_version(db, cert, make_test_bundle(days=90), "acme-staging", BOX)
    assert c.renewal_reason(cert, settings) is None
    assert c.renewal_reason(cert, AppSettings(acme_server="production")) == "Let's-Encrypt-Umgebung wurde gewechselt"
    assert c.renewal_reason(cert, settings, now + timedelta(days=65)).startswith("läuft in")

    cert.domains = ["*.example.org"]
    assert c.renewal_reason(cert, settings) == "Domains wurden geändert"

    imported = _cert(db, "Import")
    imported.source = "import"
    assert c.renewal_reason(imported, settings) is None


def test_faellige_liste_mit_wartezeit_nach_fehler(db):
    settings = AppSettings()
    cert = _cert(db)
    manual = _cert(db, "Manuell")
    manual.auto_renew = False
    assert [e.certificate.name for e in c.due_for_renewal(db, settings)] == ["Wildcard"]

    now = datetime.now(timezone.utc)
    cert.last_error, cert.last_attempt_at = "kaputt", now - timedelta(hours=1)
    assert c.due_for_renewal(db, settings, now) == []
    assert len(c.due_for_renewal(db, settings, now + c.RETRY_AFTER)) == 1
