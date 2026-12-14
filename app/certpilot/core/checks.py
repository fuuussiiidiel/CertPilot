"""Regelmäßige Prüfung der Zuweisungen.

Nach einer Verteilung prüft CertPilot einmal, ob das Ziel das neue Zertifikat
ausliefert. Danach kann sich das wieder ändern: ein Dienst startet mit einer
alten Konfiguration, jemand tauscht das Zertifikat von Hand, ein System wird
aus einer Sicherung wiederhergestellt. Darum ruft der Planer in dem unter
„Einstellungen“ gewählten Abstand für jede Zuweisung erneut verify() des
Zielmoduls auf, mit der zuletzt verteilten Version.

Geprüft werden nur Zuweisungen, deren letzte Verteilung geklappt hat und die
die aktuelle Version haben (sonst steht ohnehin eine Verteilung an).
Bei Abweichung: Mail wie bei Fehlern (höchstens eine je Tag), Entwarnung
sobald es wieder passt, auf Wunsch einmal neu verteilen.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from certpilot.core import app_settings, assignments, instances
from certpilot.core.certificates import version_bundle
from certpilot.core.events import record_event
from certpilot.db.models import Assignment, CertificateVersion

log = logging.getLogger(__name__)

EVENT_CATEGORY = "pruefung"


def interval(settings: app_settings.AppSettings) -> timedelta | None:
    return None if settings.check_interval == "off" else timedelta(hours=int(settings.check_interval))


def checkable(a: Assignment) -> bool:
    current = a.certificate.current
    return (a.last_success is True and a.deployed_version_id is not None
            and current is not None and a.deployed_version_id == current.id)


def due_checks(db: Session, settings: app_settings.AppSettings, now: datetime | None = None) -> list[Assignment]:
    """Zuweisungen, deren Prüfung fällig ist."""
    every = interval(settings)
    if every is None:
        return []
    now = now or datetime.now(timezone.utc)
    # Etwas Spielraum, damit ein stündlicher Planer „täglich“ nicht auf 25 Stunden streckt.
    every -= timedelta(minutes=10)
    return [a for a in db.scalars(select(Assignment).order_by(Assignment.id))
            if checkable(a) and (a.check_at is None or now - a.check_at >= every)]


def run_check(db: Session, assignment: Assignment, username: str | None) -> bool:
    """Prüft die Zuweisung, speichert das Ergebnis, committet. Gibt zurück, ob sie passt."""
    version = db.get(CertificateVersion, assignment.deployed_version_id) if assignment.deployed_version_id else None
    steps: list[str] = []
    if version is None:
        ok, message = False, "Es wurde noch keine Version verteilt."
    else:
        try:
            box = instances.get_box()
            module, config = assignments.build(db, assignment, box)
            result = module.verify(version_bundle(version, box), config)
            ok, message, steps = result.ok, result.message, list(result.details)
        except Exception as exc:  # Modulfehler dürfen den Planer nie aufhalten
            ok, message = False, f"Fehler im Modul: {exc.__class__.__name__}: {exc}"
    record(db, assignment, ok, message, steps, username)
    return ok


def record(db: Session, assignment: Assignment, ok: bool, message: str, steps: list[str],
           username: str | None, event: bool = True) -> None:
    """Speichert ein Prüfergebnis (auch aus einer Verteilung) und benachrichtigt bei Bedarf."""
    previous = assignment.check_ok
    assignment.check_at = datetime.now(timezone.utc)
    assignment.check_ok = ok
    assignment.check_message = message
    assignment.check_steps = steps
    if event:
        record_event(db, EVENT_CATEGORY, "pruefung", ok,
                     f"Prüfung „{assignment.certificate.name}“ → „{assignment.display_name}“: {message}", username)
    db.commit()
    try:
        from certpilot.core import notify

        notify.check_finished(db, assignment, ok, previous, automatic=username is None)
    except Exception:
        db.rollback()
        log.exception("Benachrichtigung nach der Prüfung fehlgeschlagen")
