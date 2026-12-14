"""PKCS#12 (.pfx/.p12): Schlüssel, Zertifikat und Kette in einer passwortgeschützten Datei.

Üblich für Windows, Exchange, IIS, Java und manche Firewalls.
"""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import PrivateFormat

from certpilot.core.bundle import CertificateBundle
from certpilot.core.formats import Format, register


def _render(bundle: CertificateBundle, options: dict) -> dict[str, bytes]:
    password = options.get("password") or ""
    if not password:
        raise ValueError("Für PKCS#12 ist ein Passwort nötig")
    if options.get("legacy"):
        # Ältere Systeme (z. B. Windows Server 2016, ältere Appliances) kennen
        # nur die alte Verschlüsselung (3DES/SHA-1).
        encryption = (
            PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(50000)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())
            .build(password.encode())
        )
    else:
        encryption = (
            PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(50000)
            .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
            .hmac_hash(hashes.SHA256())
            .build(password.encode())
        )
    data = pkcs12.serialize_key_and_certificates(
        name=(bundle.names[0] if bundle.names else "certpilot").encode(),
        key=bundle.private_key(),
        cert=bundle.certificate(),
        cas=bundle.chain() or None,
        encryption_algorithm=encryption,
    )
    return {"certificate.pfx": data}


def _contents(data: bytes, password: str) -> tuple[bytes, bytes, list[bytes]]:
    key, cert, chain = pkcs12.load_key_and_certificates(data, password.encode())
    if key is None or cert is None:
        raise ValueError("PFX ohne Schlüssel oder Zertifikat")
    public = key.public_key().public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)
    der = serialization.Encoding.DER
    return public, cert.public_bytes(der), [c.public_bytes(der) for c in chain or []]


def _same(expected: bytes, actual: bytes, options: dict) -> bool:
    """Gleicher Schlüssel, gleiches Zertifikat, gleiche Kette – die Verschlüsselung (Salz) darf abweichen."""
    password = options.get("password") or ""
    return _contents(expected, password) == _contents(actual, password)


register(Format(
    id="pkcs12",
    name="PKCS#12 / PFX (passwortgeschützt)",
    description="Eine Datei certificate.pfx mit Schlüssel, Zertifikat und Kette (Windows, Exchange, Java …).",
    render=_render,
    same=_same,
    options={
        "password": "Passwort für die PFX-Datei (Pflicht)",
        "legacy": "Alte Verschlüsselung (3DES) für ältere Systeme verwenden",
    },
))
