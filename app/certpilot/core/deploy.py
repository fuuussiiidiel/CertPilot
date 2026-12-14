"""Ablauf einer Verteilung: verteilen → prüfen → bei Fehler zurückspringen, alles protokollieren.

    1. Zielmodul und Zuweisungsfelder laden, aktuelle Zertifikatsversion holen
    2. deploy() – das Modul sichert vorher den alten Stand
    3. verify() – z. B. TLS-Abfrage: wird das neue Zertifikat ausgeliefert?
    4. schlägt 2 oder 3 fehl und das Modul kann es: rollback() mit der Sicherung
    5. Ergebnis als Deployment (Verlauf) und Ereignis (Protokoll) speichern

Ein Trockenlauf führt nur deploy(dry_run=True) aus und verändert nichts.
Fehler in Modulen werden abgefangen und als fehlgeschlagene Verteilung
gespeichert, damit sie nie den Hintergrundlauf beenden.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from certpilot.core import assignments, instances
from certpilot.core.certificates import version_bundle
from certpilot.core.events import record_event
from certpilot.db.models import Assignment, Deployment

log = logging.getLogger(__name__)

EVENT_CATEGORY = "verteilung"
# Nach einer fehlgeschlagenen automatischen Verteilung frühestens so spät erneut versuchen.
RETRY_AFTER = timedelta(hours=1)


def _module_error(exc: Exception) -> str:
    return f"Fehler im Modul: {exc.__class__.__name__}: {exc}"


def run_deployment(db: Session, assignment: Assignment, username: str | None, reason: str,
                   dry_run: bool = False) -> Deployment:
    """Führt eine Verteilung (oder einen Trockenlauf) aus und committet das Ergebnis."""
    version = assignment.certificate.current
    deployment = Deployment(assignment=assignment, version_id=version.id if version else None, dry_run=dry_run,
                            username=username, reason=reason[:200])
    db.add(deployment)
    steps: list[str] = []
    success, rolled_back, message = False, False, ""

    if version is None:
        message = "Das Zertifikat hat noch keine Version."
    else:
        try:
            box = instances.get_box()
            module, config = assignments.build(db, assignment, box)
            bundle = version_bundle(version, box)
        except Exception as exc:  # z. B. Modul fehlt, Schlüssel nicht entschlüsselbar
            module = None
            message = _module_error(exc)
        if module is not None:
            if dry_run and not module.supports_dry_run:
                message = "Dieses Zielmodul bietet keinen Trockenlauf an."
            else:
                success, rolled_back, message = _deploy(module, bundle, config, dry_run, steps)

    now = datetime.now(timezone.utc)
    deployment.finished_at = now
    deployment.success, deployment.rolled_back, deployment.message, deployment.steps = (
        success, rolled_back, message, steps)
    previous_success = assignment.last_success
    if not dry_run:
        assignment.last_attempt_at = now
        assignment.last_success = success
        assignment.last_message = message
        if success:
            assignment.deployed_version_id = version.id
    what = "Trockenlauf" if dry_run else "Verteilung"
    record_event(db, EVENT_CATEGORY, "trockenlauf" if dry_run else "verteilung", success,
                 f"{what} „{assignment.certificate.name}“ → „{assignment.display_name}“: {message}", username,
                 {"anlass": reason, "zurueckgesprungen": rolled_back,
                  "fingerprint_sha256": version.fingerprint_sha256 if version else None})
    db.commit()
    _notify(db, assignment, deployment, previous_success)
    if success and not dry_run:
        # Die Verteilung hat gerade selbst geprüft: das zählt als frische Prüfung.
        from certpilot.core import checks

        checks.record(db, assignment, True, "Bei der Verteilung geprüft.", [], username, event=False)
    return deployment


def _notify(db: Session, assignment: Assignment, deployment: Deployment, previous_success: bool | None) -> None:
    """E-Mail-Benachrichtigung; ein Fehler dabei darf das Ergebnis der Verteilung nie ändern."""
    from certpilot.core import notify

    try:
        notify.deployment_finished(db, assignment, deployment, previous_success)
    except Exception:
        db.rollback()
        log.exception("Benachrichtigung nach der Verteilung fehlgeschlagen")


def _deploy(module, bundle, config, dry_run: bool, steps: list[str]) -> tuple[bool, bool, str]:
    """Gibt (erfolgreich, zurückgesprungen, Meldung) zurück; schreibt die Einzelschritte in steps."""
    try:
        result = module.deploy(bundle, config, dry_run=dry_run)
    except Exception as exc:
        steps.append(_module_error(exc))
        return False, False, _module_error(exc)
    steps.extend(result.details)
    if dry_run:
        return result.ok, False, result.message

    if result.ok:
        steps.append("— Prüfung —")
        try:
            check = module.verify(bundle, config)
        except Exception as exc:
            check = type(result)(False, _module_error(exc))
        steps.extend(check.details)
        steps.append(check.message)
        if check.ok:
            return True, False, f"{result.message} {check.message}"
        failure = check.message
    else:
        failure = result.message

    if not (module.supports_rollback and result.backup):
        return False, False, failure
    steps.append("— Rücksprung auf den vorherigen Stand —")
    try:
        back = module.rollback(result.backup, config)
    except Exception as exc:
        steps.append(_module_error(exc))
        return False, False, f"{failure} Rücksprung fehlgeschlagen: {_module_error(exc)}"
    steps.extend(back.details)
    steps.append(back.message)
    if back.ok:
        return False, True, f"{failure} Vorheriger Stand wurde wiederhergestellt."
    return False, False, f"{failure} {back.message}"


def due_assignments(db: Session, now: datetime | None = None) -> list[Assignment]:
    """Zuweisungen, an die der Planer automatisch verteilen soll (mit Wartezeit nach Fehlern)."""
    now = now or datetime.now(timezone.utc)
    return [a for a in assignments.pending(db)
            if not (a.last_success is False and a.last_attempt_at and now - a.last_attempt_at < RETRY_AFTER)]
