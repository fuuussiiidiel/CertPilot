"""Ein Zertifikat mit Schlüssel und Kette, so wie es an Ziele verteilt wird."""

from dataclasses import dataclass, field
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization


@dataclass(frozen=True)
class CertificateBundle:
    """Alle Teile eines Zertifikats als PEM-Text.

    cert_pem   – das Zertifikat selbst (Blatt-Zertifikat)
    chain_pem  – Zwischenzertifikate (ohne Blatt), kann leer sein
    key_pem    – privater Schlüssel (unverschlüsselt, PKCS#8)
    """

    cert_pem: str
    key_pem: str
    chain_pem: str = ""
    _cert: x509.Certificate = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        object.__setattr__(self, "_cert", x509.load_pem_x509_certificate(self.cert_pem.encode()))

    # --- abgeleitete Angaben ---

    @property
    def fullchain_pem(self) -> str:
        """Zertifikat gefolgt von der Kette – das, was die meisten Webserver wollen."""
        return self.cert_pem.rstrip("\n") + "\n" + self.chain_pem if self.chain_pem else self.cert_pem

    @property
    def names(self) -> list[str]:
        try:
            san = self._cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            return [str(n) for n in san.get_values_for_type(x509.DNSName)]
        except x509.ExtensionNotFound:
            return []

    @property
    def not_after(self) -> datetime:
        return self._cert.not_valid_after_utc

    @property
    def fingerprint_sha256(self) -> str:
        """SHA-256 über das Zertifikat (DER), Großbuchstaben ohne Trennzeichen."""
        return self._cert.fingerprint(hashes.SHA256()).hex().upper()

    # --- Objekte für Formate ---

    def certificate(self) -> x509.Certificate:
        return self._cert

    def chain(self) -> list[x509.Certificate]:
        return x509.load_pem_x509_certificates(self.chain_pem.encode()) if self.chain_pem.strip() else []

    def private_key(self):
        return serialization.load_pem_private_key(self.key_pem.encode(), password=None)
