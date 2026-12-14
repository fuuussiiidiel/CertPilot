"""Verschlüsselung von Geheimnissen (Zugangsdaten) für die Datenbank.

Verfahren: AES-256-GCM (authentifizierte Verschlüsselung). Der 256-Bit-
Schlüssel wird mit HKDF-SHA256 aus dem Hauptschlüssel CERTPILOT_SECRET_KEY
abgeleitet. Jeder Wert bekommt eine eigene Zufallszahl (Nonce).

Gespeichertes Format (Text):  v1:<Base64(Nonce + Chiffretext + Prüfwert)>

Das "v1" erlaubt es, später das Verfahren zu wechseln und alte Werte
trotzdem noch zu lesen.
"""

import base64
import hmac
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

FORMAT_PREFIX = "v1:"
NONCE_LENGTH = 12  # Empfohlene Länge für AES-GCM
# Fester Verwendungszweck: derselbe Hauptschlüssel ergibt für andere Zwecke andere Schlüssel.
HKDF_INFO = b"certpilot:geheimnisse:v1"
MAC_INFO = b"certpilot:sicherung-mac:v1"


class DecryptionError(Exception):
    """Wert kann nicht entschlüsselt werden (falscher Hauptschlüssel oder beschädigt)."""


class SecretBox:
    def __init__(self, master_key: str):
        if not master_key:
            raise ValueError("Hauptschlüssel (CERTPILOT_SECRET_KEY) fehlt")
        key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=HKDF_INFO).derive(
            master_key.encode("utf-8")
        )
        self._aesgcm = AESGCM(key)
        # Eigener Schlüssel für Prüfsummen (HMAC-SHA256), unabhängig vom Verschlüsselungsschlüssel
        self._mac_key = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=MAC_INFO).derive(
            master_key.encode("utf-8")
        )

    def mac(self, data: bytes) -> str:
        """Prüfsumme (HMAC-SHA256, hex) über data; nur mit demselben Hauptschlüssel nachrechenbar."""
        return hmac.new(self._mac_key, data, "sha256").hexdigest()

    def mac_matches(self, data: bytes, expected: str) -> bool:
        return isinstance(expected, str) and hmac.compare_digest(self.mac(data), expected)

    def encrypt(self, plaintext: str) -> str:
        nonce = os.urandom(NONCE_LENGTH)
        ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
        return FORMAT_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")

    def decrypt(self, stored: str) -> str:
        if not stored.startswith(FORMAT_PREFIX):
            raise DecryptionError("Unbekanntes Format des verschlüsselten Werts")
        try:
            raw = base64.b64decode(stored[len(FORMAT_PREFIX):], validate=True)
            nonce, ciphertext = raw[:NONCE_LENGTH], raw[NONCE_LENGTH:]
            return self._aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")
        except (InvalidTag, ValueError) as exc:
            raise DecryptionError(
                "Entschlüsselung fehlgeschlagen (falscher Hauptschlüssel oder beschädigter Wert)"
            ) from exc
