"""Wann CertPilot eine E-Mail schickt und an wen.

Ereignisse (nur bei Abläufen im Hintergrund, nicht bei Klicks in der Oberfläche,
dort sieht man das Ergebnis ohnehin):
  Fehler   Erneuerung oder Verteilung fehlgeschlagen. Höchstens eine Mail je Tag und
           Zertifikat bzw. Zuweisung; klappt es danach wieder, eine Entwarnung.
  Erfolg   jede erfolgreiche Erneuerung und Verteilung
  Ablauf   Zertifikat läuft bald ab: je Schwelle (z. B. 14, 7, 1 Tage) eine Mail je Version

Global eingestellt (core/mail.py, MailSettings), je Zertifikat übersteuerbar:
notify_failure/notify_success/notify_expiry = "default" | "on" | "off" und eigene Empfänger.

Ein Fehler beim Versand steht im Protokoll und unterbricht nie Erneuerung oder Verteilung.
"""

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from certpilot.core import mail
from certpilot.core.certificates import days_left
from certpilot.core.events import record_event
from certpilot.core.instances import get_box
from certpilot.db.models import Assignment, Certificate, Deployment, User

log = logging.getLogger(__name__)

REPEAT_FAILURE_AFTER = timedelta(hours=24)
CHOICES = {"default": "wie in den Einstellungen", "on": "ein", "off": "aus"}
EVENTS = ("failure", "success", "expiry")


def wants(cert: Certificate, settings: mail.MailSettings, event: str) -> bool:
    """Soll für dieses Zertifikat bei diesem Ereignis gemailt werden?"""
    choice = getattr(cert, f"notify_{event}") or "default"
    if choice == "on":
        return True
    if choice == "off":
        return False
    return bool(getattr(settings, f"on_{event}"))


def recipients(db: Session, cert: Certificate, settings: mail.MailSettings) -> list[str]:
    own = mail.parse_addresses(cert.notify_recipients or "")
    if own:
        return own
    result = mail.parse_addresses(settings.recipients)
    if settings.notify_admins:
        admins = db.scalars(select(User).where(User.role == "admin", User.active.is_(True), User.email != ""))
        for user in admins:
            if user.email.lower() not in (r.lower() for r in result):
                result.append(user.email)
    return result


def _link(settings: mail.MailSettings, path: str) -> str:
    return f"\n\nIn CertPilot öffnen: {settings.base_url}{path}" if settings.base_url else ""


SENT, SKIPPED, FAILED = "sent", "skipped", "failed"


def _send(db: Session, cert: Certificate, event: str, subject: str, body: str) -> str:
    """Schickt die Mail, wenn eingeschaltet und gewünscht. Gibt SENT, SKIPPED oder FAILED zurück."""
    try:
        settings = mail.load(db, get_box())
    except Exception:
        log.exception("E-Mail-Einstellungen nicht lesbar")
        return FAILED
    if not settings.enabled or not wants(cert, settings, event):
        return SKIPPED
    to = recipients(db, cert, settings)
    footer = "\n\n-- \nCertPilot. Diese Mail wurde automatisch verschickt. Einstellungen: Einstellungen → E-Mail-Benachrichtigung."
    try:
        mail.send(settings, to, f"[CertPilot] {subject}", body.rstrip() + footer)
    except mail.MailError as exc:
        record_event(db, "mail", "versand", False, f"Mail „{subject}“ nicht verschickt: {exc}", None)
        db.commit()
        return FAILED
    record_event(db, "mail", "versand", True, f"Mail „{subject}“ an {', '.join(to)} verschickt", None)
    db.commit()
    return SENT


def _steps(steps: list[str], limit: int = 40) -> str:
    if not steps:
        return ""
    shown = steps[-limit:]
    lines = "\n".join(f"  {s}" for s in shown)
    return "\n\nEinzelschritte" + (" (die letzten)" if len(steps) > limit else "") + ":\n" + lines


# --- Erneuerung -------------------------------------------------------------------

def renewal_finished(db: Session, cert: Certificate, ok: bool, message: str, previous_error: bool,
                     automatic: bool) -> None:
    """Nach einer Ausstellung (issuing.issue_certificate)."""
    if not automatic:
        return
    state = dict(cert.notify_state or {})
    settings_link = f"/zertifikate/{cert.id}"
    now = datetime.now(timezone.utc)
    if not ok:
        last = state.get("renew_failed_at")
        if last and now - datetime.fromisoformat(last) < REPEAT_FAILURE_AFTER:
            return
        settings = _settings_for_link(db)
        body = (f"Die Erneuerung des Zertifikats „{cert.name}“ ist fehlgeschlagen.\n\n{message}\n\n"
                f"CertPilot versucht es automatisch erneut." + _link(settings, settings_link))
        if _send(db, cert, "failure", f"Erneuerung fehlgeschlagen: {cert.name}", body) == SENT:
            state["renew_failed_at"] = now.isoformat()
            _save_state(db, cert, state)
        return
    settings = _settings_for_link(db)
    if previous_error and state.pop("renew_failed_at", None):
        _save_state(db, cert, state)
        _send(db, cert, "failure", f"Erneuerung wieder erfolgreich: {cert.name}",
              f"Das Zertifikat „{cert.name}“ wurde nach einem Fehler erfolgreich erneuert.\n\n{message}"
              + _link(settings, settings_link))
        return
    _send(db, cert, "success", f"Erneuert: {cert.name}",
          f"Das Zertifikat „{cert.name}“ wurde erneuert.\n\n{message}" + _link(settings, settings_link))


def _settings_for_link(db: Session) -> mail.MailSettings:
    try:
        return mail.load(db, get_box())
    except Exception:
        return mail.MailSettings()


def _save_state(db: Session, cert: Certificate, state: dict) -> None:
    cert.notify_state = state
    db.commit()


# --- Verteilung -------------------------------------------------------------------

def deployment_finished(db: Session, assignment: Assignment, deployment: Deployment,
                        previous_success: bool | None) -> None:
    """Nach einer Verteilung (deploy.run_deployment), nicht bei Trockenläufen."""
    if deployment.dry_run or deployment.username is not None:
        return
    cert = assignment.certificate
    settings = _settings_for_link(db)
    link = _link(settings, f"/zuweisungen/{assignment.id}")
    name = f"{cert.name} → {assignment.display_name}"
    now = datetime.now(timezone.utc)
    if not deployment.success:
        last = assignment.failure_notified_at
        if previous_success is False and last and now - last < REPEAT_FAILURE_AFTER:
            return
        body = (f"Die Verteilung von „{cert.name}“ an „{assignment.display_name}“ ist fehlgeschlagen.\n\n"
                f"{deployment.message}" + _steps(deployment.steps)
                + "\n\nCertPilot versucht es frühestens in einer Stunde erneut." + link)
        if _send(db, cert, "failure", f"Verteilung fehlgeschlagen: {name}", body) == SENT:
            assignment.failure_notified_at = now
            db.commit()
        return
    if previous_success is False and assignment.failure_notified_at:
        assignment.failure_notified_at = None
        db.commit()
        _send(db, cert, "failure", f"Verteilung wieder erfolgreich: {name}",
              f"Die Verteilung von „{cert.name}“ an „{assignment.display_name}“ hat nach einem Fehler "
              f"geklappt.\n\n{deployment.message}" + link)
        return
    _send(db, cert, "success", f"Verteilt: {name}",
          f"„{cert.name}“ wurde an „{assignment.display_name}“ verteilt.\n\n{deployment.message}"
          + _steps(deployment.steps) + link)


# --- Regelmäßige Prüfung ---------------------------------------------------------

def check_finished(db: Session, assignment: Assignment, ok: bool, previous_ok: bool | None,
                   automatic: bool) -> None:
    """Nach einer Prüfung (core/checks.py). Mails nur für Prüfungen im Hintergrund, Entwarnung immer."""
    cert = assignment.certificate
    settings = _settings_for_link(db)
    link = _link(settings, f"/zuweisungen/{assignment.id}")
    name = f"{cert.name} → {assignment.display_name}"
    now = datetime.now(timezone.utc)
    if not ok:
        if not automatic:
            return
        last = assignment.check_notified_at
        if last and now - last < REPEAT_FAILURE_AFTER:
            return
        body = (f"Die regelmäßige Prüfung von „{cert.name}“ auf „{assignment.display_name}“ ist "
                f"fehlgeschlagen. Das Ziel liefert offenbar nicht mehr die verteilte Version aus.\n\n"
                f"{assignment.check_message}" + _steps(assignment.check_steps or [])
                + "\n\nAuf der Seite der Zuweisung lässt sie sich neu verteilen." + link)
        if _send(db, cert, "failure", f"Prüfung fehlgeschlagen: {name}", body) == SENT:
            assignment.check_notified_at = now
            db.commit()
        return
    if assignment.check_notified_at:
        assignment.check_notified_at = None
        db.commit()
        _send(db, cert, "failure", f"Prüfung wieder in Ordnung: {name}",
              f"„{assignment.display_name}“ liefert wieder die verteilte Version von „{cert.name}“ aus.\n\n"
              f"{assignment.check_message}" + link)


# --- Ablauf -----------------------------------------------------------------------

def check_expiry(db: Session) -> list[str]:
    """Vom Planer aufgerufen: Warnungen für Zertifikate, die bald ablaufen. Gibt die Namen zurück."""
    settings = _settings_for_link(db)
    if not settings.enabled:
        return []
    thresholds = mail.parse_days(settings.expiry_days)
    if not thresholds:
        return []
    warned = []
    for cert in db.scalars(select(Certificate).order_by(Certificate.name)):
        version = cert.current
        if version is None:
            continue
        left = days_left(version)
        level = min((t for t in thresholds if left <= t), default=None)
        if level is None:
            continue
        state = dict(cert.notify_state or {})
        expiry = state.get("expiry") or {}
        if expiry.get("version") == version.id and expiry.get("level", 999) <= level:
            continue  # für diese Version und Schwelle schon gewarnt
        when = "ist abgelaufen" if left < 0 else ("läuft heute ab" if left == 0 else f"läuft in {left} Tag(en) ab")
        reason = ""
        if cert.last_error:
            reason = f"\n\nLetzter Fehler bei der Erneuerung:\n{cert.last_error.splitlines()[0]}"
        elif cert.source == "import":
            reason = "\n\nDas Zertifikat ist importiert: Eine neue Version muss von Hand hochgeladen werden."
        elif not cert.auto_renew:
            reason = "\n\nDie automatische Erneuerung ist für dieses Zertifikat ausgeschaltet."
        body = (f"Das Zertifikat „{cert.name}“ ({', '.join(version.names)}) {when}: gültig bis "
                f"{version.not_after:%d.%m.%Y %H:%M} UTC.{reason}" + _link(settings, f"/zertifikate/{cert.id}"))
        result = _send(db, cert, "expiry", f"Zertifikat {when}: {cert.name}", body)
        if result == FAILED:
            continue  # beim nächsten Lauf erneut versuchen
        # Auch ohne Mail merken (für dieses Zertifikat ausgeschaltet), damit die Schwelle erledigt ist.
        state["expiry"] = {"version": version.id, "level": level}
        _save_state(db, cert, state)
        if result == SENT:
            warned.append(cert.name)
    return warned
