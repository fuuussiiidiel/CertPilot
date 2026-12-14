"""Hintergrundaufgaben und Planer.

Ausstellungen (DNS-Prüfung) und Verteilungen (SSH, Neuladen, TLS-Prüfung)
dauern Sekunden bis Minuten. Damit die Oberfläche nicht wartet, laufen sie in
einem Hintergrund-Thread. Es läuft immer nur eine Aufgabe gleichzeitig – das
reicht für ein paar Dutzend Zertifikate und Ziele völlig aus und vermeidet
gleichzeitige Zugriffe auf dasselbe Ziel.

Nach einer erfolgreichen Ausstellung werden alle Zuweisungen mit
„automatisch verteilen“ eingereiht. Der Planer prüft außerdem stündlich:
  - welche Zertifikate erneuert werden müssen (certificates.due_for_renewal)
  - welche Zuweisungen die aktuelle Version noch nicht haben (deploy.due_assignments)
  - welche Zuweisungen wieder geprüft werden sollen (checks.due_checks)
  - ob die tägliche Sicherung fällig ist (backup.auto_due)

CertPilot läuft als ein einziger Prozess (ein uvicorn-Worker). Mehrere
Worker würden Planer und Warteschlange vervielfachen.
"""

import logging
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from sqlalchemy.orm import Session

from certpilot.core import app_settings
from certpilot.core.certificates import due_for_renewal
from certpilot.core.deploy import due_assignments, run_deployment
from certpilot.core.issuing import issue_certificate
from certpilot.db.models import Assignment, Certificate

log = logging.getLogger("certpilot.jobs")

# Planer: erste Prüfung kurz nach dem Start, danach stündlich.
FIRST_CHECK_SECONDS = 120
CHECK_INTERVAL_SECONDS = 3600


def issue_key(certificate_id: int) -> str:
    return f"ausstellung:{certificate_id}"


def deploy_key(assignment_id: int) -> str:
    return f"verteilung:{assignment_id}"


def check_key(assignment_id: int) -> str:
    return f"pruefung:{assignment_id}"


class JobRunner:
    """Warteschlange für Hintergrundaufgaben, je Schlüssel höchstens eine wartend/laufend.

    synchronous=True führt Aufgaben sofort im aufrufenden Thread aus (für Tests).
    """

    def __init__(self, session_factory: Callable[[], Session] | None = None, synchronous: bool = False):
        self._session_factory = session_factory
        self._synchronous = synchronous
        self._executor = None if synchronous else ThreadPoolExecutor(max_workers=1,
                                                                     thread_name_prefix="certpilot-aufgabe")
        self._active: set[str] = set()
        self._lock = threading.Lock()

    def _factory(self) -> Callable[[], Session]:
        if self._session_factory is None:
            from certpilot.db.session import get_sessionmaker

            self._session_factory = get_sessionmaker()
        return self._session_factory

    def is_active(self, key: str) -> bool:
        """Wartet oder läuft gerade eine Aufgabe mit diesem Schlüssel?"""
        with self._lock:
            return key in self._active

    def _submit(self, key: str, task: Callable[[Session], None]) -> bool:
        with self._lock:
            if key in self._active:
                return False
            self._active.add(key)
        if self._synchronous:
            self._run(key, task)
        else:
            self._executor.submit(self._run, key, task)
        return True

    def _run(self, key: str, task: Callable[[Session], None]) -> None:
        try:
            with self._factory()() as db:
                task(db)
        except Exception:  # darf den Hintergrund-Thread nicht beenden
            log.exception("Aufgabe %s fehlgeschlagen", key)
        finally:
            with self._lock:
                self._active.discard(key)

    # --- Aufgaben ---

    def submit_issue(self, certificate_id: int, username: str | None, reason: str) -> bool:
        """Ausstellung einreihen. Danach werden die automatischen Zuweisungen verteilt."""
        def task(db: Session) -> None:
            certificate = db.get(Certificate, certificate_id)
            if certificate is None:
                return
            if issue_certificate(db, certificate, username, reason) is None:
                return
            to_deploy = [a.id for a in certificate.assignments if a.auto_deploy]
            db.commit()  # Lesetransaktion beenden, bevor andere Aufgaben schreiben
            for assignment_id in to_deploy:
                self.submit_deploy(assignment_id, username, "neue Zertifikatsversion")

        return self._submit(issue_key(certificate_id), task)

    def submit_deploy(self, assignment_id: int, username: str | None, reason: str, dry_run: bool = False) -> bool:
        """Verteilung (oder Trockenlauf) einreihen."""
        def task(db: Session) -> None:
            assignment = db.get(Assignment, assignment_id)
            if assignment is not None:
                run_deployment(db, assignment, username, reason, dry_run=dry_run)

        return self._submit(deploy_key(assignment_id), task)

    def submit_check(self, assignment_id: int, username: str | None) -> bool:
        """Prüfung einer Zuweisung einreihen; bei Abweichung auf Wunsch neu verteilen."""
        from certpilot.core import checks

        def task(db: Session) -> None:
            assignment = db.get(Assignment, assignment_id)
            if assignment is None or self.is_active(deploy_key(assignment_id)):
                return
            if checks.run_check(db, assignment, username):
                return
            settings = app_settings.load(db)
            if username is None and settings.check_redeploy and assignment.auto_deploy:
                db.commit()
                self.submit_deploy(assignment_id, None, "automatisch: regelmäßige Prüfung fehlgeschlagen")

        return self._submit(check_key(assignment_id), task)

    def check_due(self) -> list[str]:
        """Fällige Ausstellungen und Verteilungen einreihen. Gibt Beschreibungen der eingereihten zurück."""
        with self._factory()() as db:
            renewals = [(e.certificate.id, e.certificate.name, e.reason)
                        for e in due_for_renewal(db, app_settings.load(db))]
            deployments = [(a.id, a.certificate_id, f"{a.certificate.name} → {a.display_name}")
                           for a in due_assignments(db)]
        started = []
        for certificate_id, name, reason in renewals:
            if self.submit_issue(certificate_id, None, f"automatisch: {reason}"):
                started.append(f"Ausstellung {name}")
        for assignment_id, certificate_id, name in deployments:
            # Wenn gerade ausgestellt wird, verteilt die Ausstellung danach selbst.
            if certificate_id in {c for c, _, _ in renewals} or self.is_active(issue_key(certificate_id)):
                continue
            if self.submit_deploy(assignment_id, None, "automatisch: aktuelle Version noch nicht verteilt"):
                started.append(f"Verteilung {name}")
        started += [f"Ablaufwarnung {name}" for name in self._check_expiry()]
        started += self._queue_checks()
        started += self._queue_backup()
        return started

    def submit_backup(self) -> bool:
        """Automatische Sicherung einreihen (läuft zwischen den anderen Aufgaben, nie gleichzeitig)."""
        from certpilot.core import backup
        from certpilot.core.events import record_event

        def task(db: Session) -> None:
            settings = app_settings.load(db)
            try:
                saved = backup.save(db, automatic=True)
            except Exception as exc:
                db.rollback()
                record_event(db, "sicherung", "automatisch", False, f"Automatische Sicherung fehlgeschlagen: {exc}", None)
                db.commit()
                return
            removed = backup.prune(settings.backup_keep)
            message = f"Automatische Sicherung {saved.name} erstellt"
            if removed:
                message += f", {len(removed)} alte gelöscht"
            record_event(db, "sicherung", "automatisch", True, message, None)
            db.commit()

        return self._submit("sicherung", task)

    def _queue_backup(self) -> list[str]:
        from certpilot.core import backup

        try:
            with self._factory()() as db:
                daily = app_settings.load(db).backup_daily
            if daily and backup.auto_due() and self.submit_backup():
                return ["Sicherung"]
        except Exception:
            log.exception("Planer: Sicherung konnte nicht eingereiht werden")
        return []

    def _queue_checks(self) -> list[str]:
        from certpilot.core import checks

        with self._factory()() as db:
            due = [(a.id, a.certificate_id, f"{a.certificate.name} → {a.display_name}")
                   for a in checks.due_checks(db, app_settings.load(db))]
        started = []
        for assignment_id, certificate_id, name in due:
            if self.is_active(deploy_key(assignment_id)) or self.is_active(issue_key(certificate_id)):
                continue
            if self.submit_check(assignment_id, None):
                started.append(f"Prüfung {name}")
        return started

    def _check_expiry(self) -> list[str]:
        """Ablaufwarnungen per E-Mail (Fehler hier dürfen den Planer nicht aufhalten)."""
        from certpilot.core import notify

        try:
            with self._factory()() as db:
                return notify.check_expiry(db)
        except Exception:
            log.exception("Planer: Ablaufwarnung fehlgeschlagen")
            return []


_runner: JobRunner | None = None


def get_runner() -> JobRunner:
    global _runner
    if _runner is None:
        _runner = JobRunner()
    return _runner


def set_runner(runner: JobRunner | None) -> None:
    """Für Tests: eigene Warteschlange einsetzen (None = Standard wiederherstellen)."""
    global _runner
    _runner = runner


def start_scheduler(stop: threading.Event | None = None) -> threading.Thread:
    """Startet den Planer als Hintergrund-Thread (aus `certpilot serve`)."""
    stop = stop or threading.Event()

    def loop():
        wait = FIRST_CHECK_SECONDS
        while not stop.wait(wait):
            wait = CHECK_INTERVAL_SECONDS
            try:
                started = get_runner().check_due()
                if started:
                    log.info("Eingereiht: %s", "; ".join(started))
            except Exception:
                log.exception("Planer: Prüfung fehlgeschlagen")

    thread = threading.Thread(target=loop, name="certpilot-planer", daemon=True)
    thread.start()
    return thread
