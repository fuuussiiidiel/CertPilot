"""Der SSH-Schlüssel von CertPilot.

CertPilot hat genau ein Schlüsselpaar (Ed25519). Es wird beim ersten Bedarf
erzeugt. Der private Schlüssel steht verschlüsselt in der Datenbank
(Tabelle app_settings), der öffentliche Schlüssel wird in der Oberfläche
angezeigt und auf den Zielservern in ~/.ssh/authorized_keys eingetragen.
"""

import base64
import hashlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from sqlalchemy.orm import Session

from certpilot.core.crypto import SecretBox
from certpilot.db.models import AppSetting

PRIVATE_KEY_SETTING = "ssh_private_key"
KEY_COMMENT = "certpilot"


def _generate() -> str:
    key = ed25519.Ed25519PrivateKey.generate()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                             serialization.NoEncryption()).decode()


def private_key_pem(db: Session, box: SecretBox) -> str:
    """Privater Schlüssel (OpenSSH-PEM). Wird beim ersten Aufruf erzeugt und gespeichert (committet)."""
    row = db.get(AppSetting, PRIVATE_KEY_SETTING)
    if row is None:
        pem = _generate()
        db.add(AppSetting(key=PRIVATE_KEY_SETTING, value=box.encrypt(pem)))
        db.commit()
        return pem
    return box.decrypt(row.value)


def public_key_line(private_pem: str) -> str:
    """Zeile für authorized_keys, z. B. „ssh-ed25519 AAAA… certpilot“."""
    key = serialization.load_ssh_private_key(private_pem.encode(), password=None)
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    return f"{public.decode()} {KEY_COMMENT}"


def public_info(db: Session, box: SecretBox) -> dict:
    """Für die Oberfläche: {"line": Zeile für authorized_keys, "fingerprint": SHA256:…}."""
    line = public_key_line(private_key_pem(db, box))
    return {"line": line, "fingerprint": fingerprint(line)}


def fingerprint(public_line: str) -> str:
    """SHA256-Fingerabdruck wie bei ssh-keygen -lf."""
    blob = base64.b64decode(public_line.split()[1])
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
