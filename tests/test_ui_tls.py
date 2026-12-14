import ssl
import stat
from datetime import timedelta

from certpilot.core import ui_tls
from certpilot.db.base import utcnow


def test_namen_enthalten_immer_localhost():
    assert ui_tls.parse_names("") == ["localhost", "127.0.0.1"]
    assert ui_tls.parse_names(" host.example , 10.0.0.5,localhost") == [
        "localhost", "127.0.0.1", "host.example", "10.0.0.5"
    ]


def test_erzeugt_zertifikat_mit_engen_rechten(tmp_path):
    names = ui_tls.parse_names("host.example,10.0.0.5")
    info, what = ui_tls.ensure_ui_certificate(tmp_path / "tls", names)
    assert "neues selbstsigniertes Zertifikat" in what
    assert info.self_signed_by_certpilot
    assert set(info.names) == set(names)
    assert len(info.fingerprint_sha256.split(":")) == 32
    for f in ("ui.crt", "ui.key"):
        assert stat.S_IMODE((tmp_path / "tls" / f).stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "tls").stat().st_mode) == 0o700


def test_zertifikat_und_schluessel_passen_fuer_tls(tmp_path):
    info, _ = ui_tls.ensure_ui_certificate(tmp_path, ui_tls.parse_names(""))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(tmp_path / "ui.crt", tmp_path / "ui.key")  # wirft bei Fehlern


def test_vorhandenes_zertifikat_wird_weiterverwendet(tmp_path):
    names = ui_tls.parse_names("")
    first, _ = ui_tls.ensure_ui_certificate(tmp_path, names)
    second, what = ui_tls.ensure_ui_certificate(tmp_path, names)
    assert "vorhandenes" in what
    assert first.fingerprint_sha256 == second.fingerprint_sha256


def test_neue_namen_erzeugen_neues_zertifikat(tmp_path):
    first, _ = ui_tls.ensure_ui_certificate(tmp_path, ui_tls.parse_names(""))
    second, what = ui_tls.ensure_ui_certificate(tmp_path, ui_tls.parse_names("neu.example"))
    assert "Namen" in what
    assert first.fingerprint_sha256 != second.fingerprint_sha256


def test_bald_ablaufendes_zertifikat_wird_erneuert(tmp_path):
    names = ui_tls.parse_names("")
    first, _ = ui_tls.ensure_ui_certificate(tmp_path, names)
    later = utcnow() + timedelta(days=ui_tls.VALID_DAYS - 10)
    second, what = ui_tls.ensure_ui_certificate(tmp_path, names, now=later)
    assert "läuft bald ab" in what
    assert first.fingerprint_sha256 != second.fingerprint_sha256


def test_eigenes_zertifikat_wird_nie_ueberschrieben(tmp_path):
    # Fremdes Zertifikat simulieren: ohne CertPilot-Markierung, läuft in 5 Tagen ab.
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "eigen.example")])
    now = utcnow()
    cert = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + timedelta(days=5))
        .sign(key, hashes.SHA256())
    )
    (tmp_path / "ui.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "ui.key").write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    info, what = ui_tls.ensure_ui_certificate(tmp_path, ui_tls.parse_names("anders.example"))
    assert "eigenes Zertifikat" in what
    assert not info.self_signed_by_certpilot
