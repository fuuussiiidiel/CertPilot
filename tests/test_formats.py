import pytest
from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs12

from certpilot.core import formats
from certpilot.testing import make_test_bundle


@pytest.fixture(scope="module")
def bundle():
    return make_test_bundle()


def test_alle_formate_sind_registriert():
    ids = {f.id for f in formats.all_formats()}
    assert {"pem_einzeln", "pem_fullchain", "pem_kombiniert", "pkcs12", "der"} <= ids


def test_bundle_angaben(bundle):
    assert bundle.names == ["*.example.org", "example.org"]
    assert len(bundle.fingerprint_sha256) == 64
    assert len(bundle.chain()) == 1


def test_pem_fullchain(bundle):
    files = formats.render("pem_fullchain", bundle)
    assert set(files) == {"fullchain.pem", "privkey.pem"}
    certs = x509.load_pem_x509_certificates(files["fullchain.pem"])
    assert len(certs) == 2  # Zertifikat + Zwischenzertifikat


def test_pem_einzeln(bundle):
    files = formats.render("pem_einzeln", bundle)
    assert set(files) == {"cert.pem", "chain.pem", "privkey.pem"}
    assert b"PRIVATE KEY" in files["privkey.pem"]


def test_pem_kombiniert_enthaelt_alles(bundle):
    data = formats.render("pem_kombiniert", bundle)["combined.pem"]
    assert b"PRIVATE KEY" in data
    assert data.count(b"BEGIN CERTIFICATE") == 2


@pytest.mark.parametrize("legacy", [False, True])
def test_pkcs12(bundle, legacy):
    data = formats.render("pkcs12", bundle, {"password": "geheim", "legacy": legacy})["certificate.pfx"]
    key, cert, extra = pkcs12.load_key_and_certificates(data, b"geheim")
    assert cert.fingerprint(cert.signature_hash_algorithm).hex()  # lesbar
    assert key is not None
    assert len(extra) == 1


def test_pkcs12_ohne_passwort_wird_abgelehnt(bundle):
    with pytest.raises(ValueError):
        formats.render("pkcs12", bundle, {})


def test_der(bundle):
    data = formats.render("der", bundle)["cert.der"]
    assert x509.load_der_x509_certificate(data).serial_number == bundle.certificate().serial_number


def test_unbekanntes_format(bundle):
    with pytest.raises(KeyError):
        formats.render("gibt_es_nicht", bundle)
