"""Benutzerverwaltung (nur Administratoren)."""

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from certpilot.api.deps import admin_session, not_found
from certpilot.core import auth, twofactor
from certpilot.core.app_settings import EMAIL_PATTERN
from certpilot.core.events import record_event
from certpilot.db.models import LoginSession, User
from certpilot.db.session import get_db

router = APIRouter(prefix="/api/users")


class NewUserBody(BaseModel):
    username: str = ""
    display_name: str = ""
    email: str = ""
    role: str = "operator"
    password: str = ""


class UserBody(BaseModel):
    display_name: str = ""
    email: str = ""
    role: str = "operator"
    active: bool = True


class PasswordBody(BaseModel):
    password: str = ""


def user_info(db: Session, user: User) -> dict:
    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "role": user.role,
        "role_label": auth.ROLES.get(user.role, user.role),
        "active": user.active,
        "two_factor": user.two_factor,
        "two_factor_required": twofactor.required_for(db, user),
        "locked": auth.is_locked(user),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
        "created_at": user.created_at.isoformat() if user.created_at else None,
    }


def _check_email(email: str) -> str:
    email = email.strip()
    if email and not EMAIL_PATTERN.match(email):
        raise HTTPException(400, "Keine gültige E-Mail-Adresse.")
    return email


def _get(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise not_found()
    return user


def _keeps_an_admin(db: Session, user: User) -> bool:
    """True, wenn es ohne diesen Benutzer noch einen aktiven Administrator gibt."""
    return any(admin.id != user.id for admin in auth.active_admins(db))


@router.get("")
def list_users(_: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    users = db.scalars(select(User).order_by(User.username))
    return {"users": [user_info(db, u) for u in users],
            "roles": [{"value": k, "label": v} for k, v in auth.ROLES.items()]}


@router.post("", status_code=201)
def create_user(body: NewUserBody, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    try:
        user = auth.create_user(db, body.username, body.password, body.role, body.display_name,
                                _check_email(body.email), by=session.user.username)
    except auth.AuthError as exc:
        db.rollback()
        raise HTTPException(400, str(exc)) from None
    db.commit()
    return user_info(db, user)


@router.put("/{user_id}")
def update_user(user_id: int, body: UserBody, session: LoginSession = Depends(admin_session),
                db: Session = Depends(get_db)):
    user = _get(db, user_id)
    if body.role not in auth.ROLES:
        raise HTTPException(400, "Unbekannte Rolle.")
    losing_admin = user.is_admin and user.active and (body.role != "admin" or not body.active)
    if losing_admin and user.id == session.user.id:
        raise HTTPException(400, "Die eigene Administratorrolle lässt sich nicht entziehen und das eigene Konto "
                                 "nicht deaktivieren.")
    if losing_admin and not _keeps_an_admin(db, user):
        raise HTTPException(400, "Es muss mindestens ein aktiver Administrator bleiben.")
    changes = []
    if body.role != user.role:
        changes.append(f"Rolle {auth.ROLES[body.role]}")
    if body.active != user.active:
        changes.append("aktiviert" if body.active else "deaktiviert")
    user.display_name, user.email = body.display_name.strip()[:100], _check_email(body.email)[:255]
    user.role, user.active = body.role, body.active
    if not user.active:
        auth.end_all_sessions(db, user)
    record_event(db, "konto", "benutzer_geaendert", True,
                 f"Benutzer „{user.username}“ geändert" + (f": {', '.join(changes)}" if changes else ""),
                 session.user.username)
    db.commit()
    return user_info(db, user)


@router.post("/{user_id}/password", status_code=204)
def set_password(user_id: int, body: PasswordBody, session: LoginSession = Depends(admin_session),
                 db: Session = Depends(get_db)):
    """Neues Passwort setzen: hebt eine Sperre auf und beendet die Sitzungen des Benutzers."""
    user = _get(db, user_id)
    try:
        auth.set_password(db, user, body.password, f"Passwort von „{session.user.username}“ neu gesetzt")
    except auth.AuthError as exc:
        db.rollback()
        raise HTTPException(400, str(exc)) from None
    db.commit()


@router.post("/{user_id}/reset-2fa", status_code=204)
def reset_two_factor(user_id: int, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    """Zwei-Faktor-Anmeldung entfernen (z. B. Handy verloren). Der Benutzer richtet sie danach neu ein."""
    user = _get(db, user_id)
    twofactor.disable(db, user, f"Zwei-Faktor-Anmeldung von „{user.username}“ zurückgesetzt",
                      session.user.username)
    auth.end_all_sessions(db, user)
    db.commit()


@router.post("/{user_id}/unlock", status_code=204)
def unlock(user_id: int, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    user = _get(db, user_id)
    user.locked_until, user.failed_logins = None, 0
    record_event(db, "konto", "entsperrt", True, f"Benutzer „{user.username}“ entsperrt", session.user.username)
    db.commit()


@router.delete("/{user_id}", status_code=204)
def delete_user(user_id: int, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    user = _get(db, user_id)
    if user.id == session.user.id:
        raise HTTPException(400, "Das eigene Konto lässt sich nicht löschen.")
    if user.is_admin and user.active and not _keeps_an_admin(db, user):
        raise HTTPException(400, "Es muss mindestens ein aktiver Administrator bleiben.")
    record_event(db, "konto", "benutzer_geloescht", True, f"Benutzer „{user.username}“ gelöscht",
                 session.user.username)
    db.delete(user)
    db.commit()
