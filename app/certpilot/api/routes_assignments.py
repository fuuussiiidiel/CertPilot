"""Zuweisungen: anlegen, bearbeiten, Trockenlauf, verteilen, Verlauf."""

from fastapi import APIRouter, Depends
from pydantic import ValidationError
from sqlalchemy.orm import Session

from certpilot.api import serialize
from certpilot.api.deps import FieldErrors, bad_request, current_session, not_found, removal_report, username
from certpilot.api.fields import admin_only_changes, describe, parse_values
from certpilot.core import assignments, instances
from certpilot.core.instances import InstanceError
from certpilot.core.jobs import deploy_key, get_runner, issue_key
from certpilot.db.models import Assignment, Certificate, LoginSession
from certpilot.db.session import get_db
from certpilot.modules.base import ModuleKind

router = APIRouter(prefix="/api/assignments", dependencies=[Depends(current_session)])

HISTORY_LIMIT = 30


def _certificate(db: Session, certificate_id) -> Certificate:
    cert = db.get(Certificate, int(certificate_id or 0))
    if cert is None:
        raise bad_request("Unbekanntes Zertifikat.")
    return cert


def _target(db: Session, target_id):
    target = instances.get_instance(db, ModuleKind.TARGET, int(target_id or 0))
    if target is None:
        raise bad_request("Unbekanntes Ziel.")
    return target


def _load(db: Session, assignment_id: int) -> Assignment:
    assignment = db.get(Assignment, assignment_id)
    if assignment is None:
        raise not_found()
    return assignment


def _target_class(target):
    try:
        return assignments.target_class(target)
    except InstanceError as exc:
        raise bad_request(str(exc)) from None


def _detail(a: Assignment) -> dict:
    cls = _target_class(a.target)
    data = serialize.assignment_summary(a)
    data["module"] = serialize.module_info(cls)
    data["fields"] = describe(cls.Assignment, serialize.visible_values(cls.Assignment, a.config),
                              serialize.stored_secrets(cls.Assignment, a.config))
    data["history"] = [serialize.deployment_info(d) for d in a.deployments[:HISTORY_LIMIT]]
    data["has_version"] = a.certificate.current is not None
    data["check_steps"] = a.check_steps or []
    return data


def _validated(cls, data: dict, session: LoginSession, stored: dict | None = None):
    try:
        config = cls.Assignment.model_validate(data)
    except ValidationError as exc:
        raise FieldErrors.from_validation(exc) from None
    if not session.user.is_admin and (errors := admin_only_changes(cls.Assignment, config, stored)):
        raise FieldErrors(errors, "Eigene Befehle dürfen nur Administratoren setzen oder ändern.")
    return config


@router.post("", status_code=201)
def create(body: dict, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    cert, target = _certificate(db, body.get("certificate_id")), _target(db, body.get("target_id"))
    cls = _target_class(target)
    config = _validated(cls, parse_values(cls.Assignment, body.get("values")), session)
    try:
        assignment = assignments.save(db, certificate=cert, target=target, label=str(body.get("label", "")),
                                      config=config, auto_deploy=bool(body.get("auto_deploy", True)),
                                      username=username(session))
        db.commit()
    except InstanceError as exc:
        db.rollback()
        raise bad_request(str(exc)) from None
    return _detail(assignment)


@router.get("/{assignment_id}")
def get_one(assignment_id: int, db: Session = Depends(get_db)):
    return _detail(_load(db, assignment_id))


@router.put("/{assignment_id}")
def update(assignment_id: int, body: dict, session: LoginSession = Depends(current_session),
           db: Session = Depends(get_db)):
    a = _load(db, assignment_id)
    cls = _target_class(a.target)
    box = instances.get_box()
    data = instances.merge_secrets(cls.Assignment, parse_values(cls.Assignment, body.get("values")), a.config, box)
    config = _validated(cls, data, session, a.config)
    try:
        assignments.save(db, certificate=a.certificate, target=a.target, label=str(body.get("label", "")),
                         config=config, auto_deploy=bool(body.get("auto_deploy", True)),
                         username=username(session), assignment=a, box=box)
        db.commit()
    except InstanceError as exc:
        db.rollback()
        raise bad_request(str(exc)) from None
    return _detail(a)


def _start(db: Session, assignment_id: int, session: LoginSession, dry_run: bool) -> dict:
    a = _load(db, assignment_id)
    if a.certificate.current is None:
        raise bad_request("Das Zertifikat hat noch keine Version – erst ausstellen oder importieren.")
    get_runner().submit_deploy(a.id, username(session), "manuell gestartet", dry_run=dry_run)
    db.expire_all()  # bei synchroner Ausführung (Tests) den neuen Stand lesen
    return _detail(_load(db, assignment_id))


@router.post("/{assignment_id}/dry-run", status_code=202)
def dry_run(assignment_id: int, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    return _start(db, assignment_id, session, dry_run=True)


@router.post("/{assignment_id}/deploy", status_code=202)
def deploy_now(assignment_id: int, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    return _start(db, assignment_id, session, dry_run=False)


@router.post("/{assignment_id}/check", status_code=202)
def check_now(assignment_id: int, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    """Prüft sofort, ob das Ziel die verteilte Version ausliefert (ohne etwas zu verändern)."""
    a = _load(db, assignment_id)
    if a.deployed_version_id is None:
        raise bad_request("Es wurde noch keine Version verteilt – erst verteilen.")
    if get_runner().is_active(deploy_key(a.id)):
        raise bad_request("Bitte warten, bis die laufende Verteilung beendet ist.")
    get_runner().submit_check(a.id, username(session))
    db.expire_all()
    return _detail(_load(db, assignment_id))


@router.delete("/{assignment_id}")
def delete(assignment_id: int, remove_files: bool = False, session: LoginSession = Depends(current_session),
           db: Session = Depends(get_db)):
    """Löscht die Zuweisung; mit remove_files=true vorher Dateien und leeren Ordner auf dem Ziel entfernen."""
    a = _load(db, assignment_id)
    if get_runner().is_active(deploy_key(a.id)) or get_runner().is_active(issue_key(a.certificate_id)):
        raise bad_request("Bitte warten, bis die laufende Aufgabe beendet ist.")
    try:
        removed = assignments.cleanup_all(db, [a]) if remove_files else {}
    except assignments.CleanupError as exc:
        raise bad_request(f"{exc} Die Zuweisung wurde nicht gelöscht.") from None
    assignments.delete(db, a, username(session), removed.get(a.id))
    db.commit()
    return removal_report(removed)
