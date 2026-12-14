"""Benutzer, Passwörter und Anmeldesitzungen.

- Passwörter werden mit Argon2id gehasht (argon2-cffi, empfohlene Standardwerte).
- Nach MAX_FAILED_LOGINS Fehlversuchen wird das Konto für LOCK_MINUTES gesperrt.
- Eine Sitzung ist ein zufälliges Token im Cookie; in der Datenbank liegt nur
  dessen SHA-256-Hash.
"""

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from certpilot.core.events import record_event
from certpilot.db.base import utcnow
from certpilot.db.models import AuthChallenge, LoginSession, User

MAX_FAILED_LOGINS = 5
LOCK_MINUTES = 15
MIN_PASSWORD_LENGTH = 12

# Rollen: Schlüssel wie in users.role gespeichert, Wert für die Oberfläche
ROLES = {
    "admin": "Administrator",  # alles, auch Benutzer und Einstellungen
    "operator": "Bediener",  # Zertifikate, Ziele, DNS, Zuweisungen, Verteilen
    "viewer": "Nur lesen",  # alles ansehen, nichts ändern, keine privaten Schlüssel
}

_hasher = PasswordHasher()
# Wird bei unbekannten Benutzernamen geprüft, damit die Antwortzeit nicht
# verrät, ob ein Benutzer existiert.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


class AuthError(Exception):
    """Fehler mit einer Meldung, die so in der Oberfläche angezeigt werden darf."""


# --- Passwörter -----------------------------------------------------------

def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def check_password_policy(password: str) -> None:
    """Wirft AuthError, wenn das Passwort zu schwach ist."""
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Das Passwort muss mindestens {MIN_PASSWORD_LENGTH} Zeichen lang sein.")


# --- Benutzer -------------------------------------------------------------

def get_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == username))


def any_user_exists(db: Session) -> bool:
    return db.scalar(select(User.id).limit(1)) is not None


def create_user(db: Session, username: str, password: str, role: str = "admin", display_name: str = "",
                email: str = "", by: str | None = None) -> User:
    username = username.strip()
    if not username:
        raise AuthError("Der Benutzername darf nicht leer sein.")
    if len(username) > 64 or any(ch.isspace() for ch in username):
        raise AuthError("Der Benutzername darf keine Leerzeichen enthalten und höchstens 64 Zeichen lang sein.")
    if get_user(db, username):
        raise AuthError(f"Der Benutzer „{username}“ existiert bereits.")
    if role not in ROLES:
        raise AuthError("Unbekannte Rolle.")
    check_password_policy(password)
    user = User(username=username, password_hash=hash_password(password), failed_logins=0, role=role,
                display_name=display_name.strip(), email=email.strip(), active=True, recovery_codes=[])
    db.add(user)
    record_event(db, "konto", "benutzer_angelegt", True, f"Benutzer „{username}“ angelegt ({ROLES[role]})",
                 by or username)
    return user


def active_admins(db: Session) -> list[User]:
    return list(db.scalars(select(User).where(User.role == "admin", User.active.is_(True))))


def end_all_sessions(db: Session, user: User) -> None:
    """Beendet alle Sitzungen des Benutzers und verwirft begonnene Anmeldungen (offene Zwei-Faktor-Schritte).

    Aufgerufen bei Passwortwechsel und -reset, Deaktivierung, Zurücksetzen und
    Einrichten der Zwei-Faktor-Anmeldung.
    """
    db.execute(delete(LoginSession).where(LoginSession.user_id == user.id))
    db.execute(delete(AuthChallenge).where(AuthChallenge.user_id == user.id))


def set_password(db: Session, user: User, new_password: str, reason: str) -> None:
    """Setzt ein neues Passwort, hebt eine Sperre auf und beendet alle Sitzungen des Benutzers."""
    check_password_policy(new_password)
    user.password_hash = hash_password(new_password)
    user.failed_logins = 0
    user.locked_until = None
    end_all_sessions(db, user)
    record_event(db, "konto", "passwort_gesetzt", True, reason, user.username)


# --- Anmeldung ------------------------------------------------------------

def authenticate(db: Session, username: str, password: str, now: datetime | None = None) -> User:
    """Prüft Benutzername und Passwort. Gibt den Benutzer zurück oder wirft AuthError.

    Die Fehlermeldung unterscheidet absichtlich nicht zwischen „Benutzer
    unbekannt“ und „Passwort falsch“.
    """
    now = now or utcnow()
    generic_error = AuthError("Benutzername oder Passwort ist falsch.")
    user = get_user(db, username.strip())

    if user is None:
        verify_password(_DUMMY_HASH, password)  # gleiche Antwortzeit wie bei echtem Benutzer
        record_event(db, "anmeldung", "login", False, "Unbekannter Benutzername", username[:64])
        db.commit()
        raise generic_error

    if user.locked_until and user.locked_until > now:
        record_event(db, "anmeldung", "login", False, "Konto gesperrt", user.username)
        db.commit()
        raise AuthError(
            "Zu viele Fehlversuche. Das Konto ist vorübergehend gesperrt, bitte später erneut versuchen."
        )

    if not verify_password(user.password_hash, password):
        register_failure(db, user, "Falsches Passwort", now)
        raise generic_error

    if not user.active:
        record_event(db, "anmeldung", "login", False, "Konto deaktiviert", user.username)
        db.commit()
        raise AuthError("Dieses Konto ist deaktiviert.")

    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    return user


def register_failure(db: Session, user: User, reason: str, now: datetime | None = None) -> None:
    """Fehlversuch zählen (Passwort oder Code) und das Konto nach zu vielen Versuchen sperren."""
    now = now or utcnow()
    # Atomar in der Datenbank hochzählen: gleichzeitige Fehlversuche gehen nicht verloren.
    db.execute(update(User).where(User.id == user.id).values(failed_logins=User.failed_logins + 1)
               .execution_options(synchronize_session=False))
    db.refresh(user, ["failed_logins"])
    message = f"{reason} (Fehlversuch {user.failed_logins})"
    if user.failed_logins >= MAX_FAILED_LOGINS:
        user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
        user.failed_logins = 0
        message += f", Konto für {LOCK_MINUTES} Minuten gesperrt"
    record_event(db, "anmeldung", "login", False, message, user.username)
    db.commit()


def complete_login(db: Session, user: User, how: str = "", now: datetime | None = None) -> None:
    """Anmeldung abgeschlossen (nach Passwort und gegebenenfalls zweitem Faktor)."""
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now or utcnow()
    record_event(db, "anmeldung", "login", True, f"Angemeldet{how}", user.username)


def is_locked(user: User, now: datetime | None = None) -> bool:
    return bool(user.locked_until and user.locked_until > (now or utcnow()))


# --- Sitzungen ------------------------------------------------------------

@dataclass
class NewSession:
    token: str  # kommt ins Cookie, wird nirgends gespeichert
    session: LoginSession


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def create_session(db: Session, user: User, lifetime: timedelta, now: datetime | None = None,
                   second_factor: bool = False) -> NewSession:
    """Neue Sitzung. second_factor=True nur nach bestandenem zweitem Faktor (oder beim Einrichten)."""
    now = now or utcnow()
    # Bei der Gelegenheit abgelaufene Sitzungen aufräumen.
    db.execute(delete(LoginSession).where(LoginSession.expires_at < now))
    token = secrets.token_urlsafe(32)
    session = LoginSession(
        token_hash=_hash_token(token),
        user=user,
        csrf_token=secrets.token_urlsafe(32),
        created_at=now,
        expires_at=now + lifetime,
        second_factor=second_factor,
    )
    db.add(session)
    return NewSession(token=token, session=session)


def resolve_session(db: Session, token: str | None, now: datetime | None = None) -> LoginSession | None:
    """Findet die gültige Sitzung zu einem Cookie-Token, sonst None."""
    if not token:
        return None
    now = now or utcnow()
    session = db.scalar(select(LoginSession).where(LoginSession.token_hash == _hash_token(token)))
    if session is None or session.expires_at <= now or not session.user.active:
        return None
    if session.user.two_factor and not session.second_factor:
        # Sitzung von vor der Einrichtung der Zwei-Faktor-Anmeldung (oder ohne zweiten Faktor): ungültig.
        return None
    return session


def end_session(db: Session, session: LoginSession) -> None:
    record_event(db, "anmeldung", "logout", True, "Abgemeldet", session.user.username)
    db.delete(session)


def csrf_matches(expected: str, given: str | None) -> bool:
    """Vergleicht CSRF-Tokens in konstanter Zeit."""
    return bool(given) and hmac.compare_digest(expected, given)
