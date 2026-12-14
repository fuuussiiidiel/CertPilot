"""Gemeinsame Bausteine der API: Anmeldung prüfen, Fehlerantworten."""

from fastapi import Depends, HTTPException, Request
from pydantic import ValidationError
from sqlalchemy.orm import Session

from certpilot.core import auth
from certpilot.core.instances import validation_messages
from certpilot.db.models import LoginSession
from certpilot.db.session import get_db

SESSION_COOKIE = "certpilot_sitzung"
# Ändernde Aufrufe brauchen diesen Header (Schutz gegen CSRF, siehe main.py).
CSRF_HEADER = "X-CertPilot-Request"


# Immer erreichbar, auch ohne eingerichtete Pflicht-2FA und mit Rolle „Nur lesen“: das eigene Konto.
OWN_ACCOUNT_PATHS = ("/api/auth/",)
TWO_FACTOR_HEADER = "X-CertPilot-2FA"


def current_session(request: Request, db: Session = Depends(get_db)) -> LoginSession:
    """Angemeldete Sitzung. Prüft dabei Pflicht zur Zwei-Faktor-Anmeldung und Rolle „Nur lesen“."""
    from certpilot.core import twofactor

    session = auth.resolve_session(db, request.cookies.get(SESSION_COOKIE))
    if session is None:
        raise HTTPException(401, "Bitte anmelden.")
    own_account = request.url.path.startswith(OWN_ACCOUNT_PATHS)
    user = session.user
    if not own_account and not user.two_factor and twofactor.required_for(db, user):
        raise HTTPException(403, "Die Zwei-Faktor-Anmeldung ist Pflicht. Bitte unter „Mein Konto“ einrichten.",
                            headers={TWO_FACTOR_HEADER: "setup-required"})
    if not own_account and request.method not in ("GET", "HEAD") and user.role == "viewer":
        raise HTTPException(403, "Mit der Rolle „Nur lesen“ lässt sich nichts ändern.")
    return session


def admin_session(session: LoginSession = Depends(current_session)) -> LoginSession:
    """Nur für Administratoren (Benutzer, Einstellungen)."""
    if not session.user.is_admin:
        raise HTTPException(403, "Dafür sind Administratorrechte nötig.")
    return session


def username(session: LoginSession) -> str:
    return session.user.username


class FieldErrors(Exception):
    """Eingaben passen nicht: Meldung je Feld (wird als HTTP 422 beantwortet)."""

    def __init__(self, fields: dict[str, str], message: str = "Bitte die markierten Felder prüfen."):
        super().__init__(message)
        self.message = message
        self.fields = fields

    @classmethod
    def from_validation(cls, exc: ValidationError) -> "FieldErrors":
        return cls(validation_messages(exc))


def bad_request(message: str) -> HTTPException:
    return HTTPException(400, message)


def not_found() -> HTTPException:
    return HTTPException(404, "Nicht gefunden.")


def removal_report(removed: dict) -> dict:
    """Antwort beim Löschen: was auf den Zielen entfernt wurde (Ergebnisse von assignments.cleanup)."""
    messages = [r.message for r in removed.values()]
    details = [line for r in removed.values() for line in r.details]
    return {"message": " ".join(messages), "details": details}
