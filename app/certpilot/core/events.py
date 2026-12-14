"""Ereignisprotokoll: einheitliche Funktion zum Festhalten von Ereignissen."""

from sqlalchemy.orm import Session

from certpilot.db.models import Event


def record_event(
    db: Session,
    category: str,
    action: str,
    success: bool,
    message: str = "",
    username: str | None = None,
    details: dict | None = None,
) -> Event:
    """Legt ein Ereignis an. Speichert noch nicht – das macht der Aufrufer mit commit().

    Wichtig: In message und details niemals Passwörter oder Schlüssel ablegen.
    """
    event = Event(
        category=category,
        action=action,
        success=success,
        message=message,
        username=username,
        details=details,
    )
    db.add(event)
    return event
