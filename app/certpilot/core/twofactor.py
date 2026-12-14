"""Zwei-Faktor-Anmeldung mit TOTP (Codes aus Authenticator-Apps).

- Geheimnis verschlüsselt gespeichert (SecretBox), QR-Code lokal erzeugt
- jeder Code nur einmal (gespeicherter Zeitschritt), Toleranz ±30 Sekunden
- 10 Wiederherstellungscodes, nur als Argon2-Hash gespeichert, je einmal verwendbar
- Pflicht über die Einstellung „Zwei-Faktor-Anmeldung“ (für alle oder nur Administratoren)
- Anmeldung in zwei Schritten: nach dem Passwort ein Zwischenschritt (AuthChallenge,
  5 Minuten, 5 Versuche), erst nach dem Code entsteht die Sitzung
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import timedelta

from sqlalchemy import delete
from sqlalchemy.orm import Session

from certpilot.core import app_settings, totp
from certpilot.core.auth import hash_password, verify_password
from certpilot.core.crypto import SecretBox
from certpilot.core.events import record_event
from certpilot.db.base import utcnow
from certpilot.db.models import AuthChallenge, User

ISSUER = "CertPilot"
RECOVERY_COUNT = 10
CHALLENGE_MINUTES = 5
CHALLENGE_ATTEMPTS = 5
_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"  # ohne leicht verwechselbare Zeichen


# --- Pflicht ---------------------------------------------------------------

def required_for(db: Session, user: User) -> bool:
    policy = app_settings.load(db).two_factor_policy
    return policy == "all" or (policy == "admins" and user.is_admin)


# --- Einrichtung -----------------------------------------------------------

@dataclass
class Enrollment:
    secret: str
    uri: str
    qr_svg: str


def start_enrollment(user: User, box: SecretBox) -> Enrollment:
    secret = totp.random_secret()
    user.totp_pending_enc = box.encrypt(secret)
    uri = totp.provisioning_uri(secret, user.username, ISSUER)
    return Enrollment(secret, uri, totp.qr_svg(uri))


def activate(db: Session, user: User, box: SecretBox, code: str) -> list[str] | None:
    """Einrichtung mit einem gültigen Code abschließen. Gibt die Wiederherstellungscodes zurück (nur einmal)."""
    if not user.totp_pending_enc:
        return None
    secret = box.decrypt(user.totp_pending_enc)
    step = totp.matching_step(secret, code)
    if step is None:
        return None
    user.totp_secret_enc, user.totp_pending_enc = user.totp_pending_enc, None
    user.totp_enabled_at, user.totp_last_step = utcnow(), step
    record_event(db, "konto", "2fa_eingerichtet", True, "Zwei-Faktor-Anmeldung eingerichtet", user.username)
    return new_recovery_codes(user)


def new_recovery_codes(user: User) -> list[str]:
    codes = ["".join(secrets.choice(_ALPHABET) for _ in range(4)) + "-"
             + "".join(secrets.choice(_ALPHABET) for _ in range(4)) for _ in range(RECOVERY_COUNT)]
    user.recovery_codes = [hash_password(code) for code in codes]
    return codes


def disable(db: Session, user: User, reason: str, by: str) -> None:
    user.totp_secret_enc = user.totp_pending_enc = None
    user.totp_enabled_at = user.totp_last_step = None
    user.recovery_codes = []
    record_event(db, "konto", "2fa_entfernt", True, reason, by)


# --- Prüfung ----------------------------------------------------------------

def verify(user: User, box: SecretBox, code: str) -> str | None:
    """Code oder Wiederherstellungscode prüfen. Rückgabe: "totp", "recovery" oder None."""
    if user.totp_secret_enc:
        step = totp.matching_step(box.decrypt(user.totp_secret_enc), code)
        if step is not None and step > (user.totp_last_step if user.totp_last_step is not None else -1):
            user.totp_last_step = step
            return "totp"
    cleaned = code.strip().lower()
    if len(cleaned) == 9 and cleaned[4] == "-":
        for index, hashed in enumerate(user.recovery_codes or []):
            if verify_password(hashed, cleaned):
                user.recovery_codes = [h for i, h in enumerate(user.recovery_codes) if i != index]
                return "recovery"
    return None


# --- Zwischenschritt der Anmeldung -------------------------------------------

def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def create_challenge(db: Session, user: User) -> str:
    now = utcnow()
    db.execute(delete(AuthChallenge).where(AuthChallenge.expires_at < now))
    token = secrets.token_urlsafe(32)
    db.add(AuthChallenge(token_hash=_hash(token), user_id=user.id,
                         expires_at=now + timedelta(minutes=CHALLENGE_MINUTES), attempts=0))
    return token


def challenge_user(db: Session, token: str) -> tuple[AuthChallenge, User] | None:
    item = db.get(AuthChallenge, _hash(token)) if token else None
    if item is None:
        return None
    if item.expires_at <= utcnow() or item.attempts >= CHALLENGE_ATTEMPTS:
        db.delete(item)
        db.commit()
        return None
    user = db.get(User, item.user_id)
    return (item, user) if user is not None else None
