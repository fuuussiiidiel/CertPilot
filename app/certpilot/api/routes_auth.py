"""Anmelden (mit Zwei-Faktor-Schritt), Abmelden, eigenes Konto: Profil, Passwort, Zwei-Faktor-Anmeldung."""

from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from certpilot import __version__
from certpilot.api.deps import SESSION_COOKIE, current_session
from certpilot.core import auth, login_limit, twofactor
from certpilot.core.app_settings import EMAIL_PATTERN
from certpilot.core.events import record_event
from certpilot.core.instances import get_box
from certpilot.db.models import LoginSession, User
from certpilot.db.session import get_db
from certpilot.settings import get_settings

router = APIRouter(prefix="/api")


class LoginBody(BaseModel):
    username: str = ""
    password: str = ""


class SecondFactorBody(BaseModel):
    challenge: str = ""
    code: str = ""


class PasswordBody(BaseModel):
    current_password: str = ""
    new_password: str = ""
    new_password_repeat: str = ""


class ProfileBody(BaseModel):
    display_name: str = ""
    email: str = ""


class CodeBody(BaseModel):
    code: str = ""


class PasswordConfirmBody(BaseModel):
    password: str = ""


def me_info(db: Session, user: User) -> dict:
    return {
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "role": user.role,
        "role_label": auth.ROLES.get(user.role, user.role),
        "two_factor": user.two_factor,
        "two_factor_required": twofactor.required_for(db, user),
        "last_login_at": user.last_login_at.isoformat() if user.last_login_at else None,
    }


def _start_session(db: Session, user: User, response: Response, how: str = "", second_factor: bool = False) -> dict:
    auth.complete_login(db, user, how)
    _issue_session(db, user, response, second_factor)
    return me_info(db, user)


def _issue_session(db: Session, user: User, response: Response, second_factor: bool) -> None:
    """Neue Sitzung anlegen, festschreiben und als Cookie setzen."""
    settings = get_settings()
    new = auth.create_session(db, user, timedelta(hours=settings.session_hours), second_factor=second_factor)
    db.commit()
    response.set_cookie(
        SESSION_COOKIE,
        new.token,
        max_age=settings.session_hours * 3600,
        httponly=True,  # für JavaScript unsichtbar
        samesite="strict",  # wird bei Aufrufen von fremden Seiten nicht mitgeschickt
        secure=True,  # nur über HTTPS
    )


@router.get("/setup")
def setup_status(db: Session = Depends(get_db)):
    """Ohne Anmeldung: Version und ob schon ein Benutzer existiert (für die Anmeldeseite)."""
    return {"version": __version__, "has_users": auth.any_user_exists(db)}


def _client_address(request: Request) -> str:
    return request.client.host if request.client else "unbekannt"


@router.post("/auth/login")
def login(body: LoginBody, request: Request, response: Response, db: Session = Depends(get_db)):
    try:
        login_limit.count_attempt(_client_address(request))
        with login_limit.password_slot():
            user = auth.authenticate(db, body.username, body.password)
    except login_limit.TooManyAttempts as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(exc.retry_after)}) from None
    except auth.AuthError as exc:
        db.commit()  # Fehlversuch und Protokolleintrag speichern
        raise HTTPException(401, str(exc)) from None
    if user.two_factor:
        # Passwort stimmt; die Sitzung entsteht erst nach dem Code.
        challenge = twofactor.create_challenge(db, user)
        db.commit()
        return {"two_factor": True, "challenge": challenge}
    return _start_session(db, user, response)


@router.post("/auth/login/2fa")
def login_second_factor(body: SecondFactorBody, request: Request, response: Response,
                        db: Session = Depends(get_db)):
    """Zweiter Schritt: Code aus der App oder ein Wiederherstellungscode."""
    try:
        login_limit.count_attempt(_client_address(request))
    except login_limit.TooManyAttempts as exc:
        raise HTTPException(429, str(exc), headers={"Retry-After": str(exc.retry_after)}) from None
    found = twofactor.challenge_user(db, body.challenge)
    if found is None or not found[1].active:
        raise HTTPException(401, "Die Anmeldung ist abgelaufen. Bitte erneut anmelden.")
    challenge, user = found
    if auth.is_locked(user):
        raise HTTPException(401, "Zu viele Fehlversuche. Das Konto ist vorübergehend gesperrt, bitte später "
                                 "erneut versuchen.")
    # Versuch zuerst zählen und festschreiben: gleichzeitige Anfragen teilen sich die 5 Versuche.
    if not twofactor.reserve_attempt(db, challenge):
        db.commit()
        raise HTTPException(401, "Die Anmeldung ist abgelaufen. Bitte erneut anmelden.")
    db.commit()
    how = twofactor.verify(db, user, get_box(), body.code)
    if how is None:
        auth.register_failure(db, user, "Falscher Code der Zwei-Faktor-Anmeldung")
        raise HTTPException(401, "Der Code ist falsch oder wurde schon verwendet.")
    if not twofactor.finish_challenge(db, challenge):
        db.rollback()  # Code bleibt unverbraucht; der Zwischenschritt hat schon eine Sitzung ergeben
        raise HTTPException(401, "Die Anmeldung ist abgelaufen. Bitte erneut anmelden.")
    note = ""
    if how == "recovery":
        note = f" (mit Wiederherstellungscode, noch {len(user.recovery_codes)} übrig)"
    return _start_session(db, user, response, note, second_factor=True)


@router.post("/auth/logout", status_code=204)
def logout(response: Response, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    auth.end_session(db, session)
    db.commit()
    response.delete_cookie(SESSION_COOKIE)


@router.get("/auth/me")
def me(session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    return me_info(db, session.user)


@router.put("/auth/profile")
def save_profile(body: ProfileBody, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    email = body.email.strip()
    if email and not EMAIL_PATTERN.match(email):
        raise HTTPException(400, "Keine gültige E-Mail-Adresse.")
    user = session.user
    user.display_name, user.email = body.display_name.strip()[:100], email[:255]
    record_event(db, "konto", "profil_geaendert", True, "Profil geändert", user.username)
    db.commit()
    return me_info(db, user)


@router.post("/auth/password", status_code=204)
def change_password(body: PasswordBody, response: Response, session: LoginSession = Depends(current_session),
                    db: Session = Depends(get_db)):
    user = session.user
    if not auth.verify_password(user.password_hash, body.current_password):
        raise HTTPException(400, "Das aktuelle Passwort ist falsch.")
    if body.new_password != body.new_password_repeat:
        raise HTTPException(400, "Die beiden neuen Passwörter stimmen nicht überein.")
    try:
        # Beendet alle Sitzungen des Benutzers, auch auf anderen Geräten.
        auth.set_password(db, user, body.new_password, "Passwort über die Weboberfläche geändert")
    except auth.AuthError as exc:
        db.rollback()
        raise HTTPException(400, str(exc)) from None
    db.commit()
    response.delete_cookie(SESSION_COOKIE)


# --- Zwei-Faktor-Anmeldung im eigenen Konto -------------------------------------------

@router.get("/auth/2fa")
def two_factor_state(session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    user = session.user
    return {"enabled": user.two_factor, "required": twofactor.required_for(db, user),
            "recovery_left": len(user.recovery_codes or []),
            "enabled_at": user.totp_enabled_at.isoformat() if user.totp_enabled_at else None}


@router.post("/auth/2fa/setup")
def two_factor_setup(session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    user = session.user
    if user.two_factor:
        raise HTTPException(400, "Die Zwei-Faktor-Anmeldung ist bereits eingerichtet.")
    enrollment = twofactor.start_enrollment(user, get_box())
    db.commit()
    return {"secret": enrollment.secret, "uri": enrollment.uri, "qr_svg": enrollment.qr_svg}


@router.post("/auth/2fa/activate")
def two_factor_activate(body: CodeBody, response: Response, session: LoginSession = Depends(current_session),
                        db: Session = Depends(get_db)):
    user = session.user
    codes = twofactor.activate(db, user, get_box(), body.code)
    if codes is None:
        raise HTTPException(400, "Der Code passt nicht. Uhrzeit auf dem Handy prüfen und den aktuellen Code "
                                 "eingeben.")
    # Alle bisherigen Sitzungen (auch auf anderen Geräten) entstanden ohne zweiten Faktor: beenden.
    # Diese hier wird durch eine neue ersetzt, die den eben bestandenen Code festhält.
    auth.end_all_sessions(db, user)
    _issue_session(db, user, response, second_factor=True)
    return {"recovery_codes": codes}


@router.post("/auth/2fa/recovery-codes")
def two_factor_new_codes(body: CodeBody, session: LoginSession = Depends(current_session),
                         db: Session = Depends(get_db)):
    user = session.user
    if not user.two_factor or twofactor.verify(db, user, get_box(), body.code) != "totp":
        db.rollback()  # ein versehentlich eingegebener Wiederherstellungscode bleibt gültig
        raise HTTPException(400, "Bitte einen gültigen Code aus der App eingeben.")
    codes = twofactor.new_recovery_codes(user)
    record_event(db, "konto", "2fa_codes_erneuert", True, "Neue Wiederherstellungscodes erzeugt", user.username)
    db.commit()
    return {"recovery_codes": codes}


@router.post("/auth/2fa/disable", status_code=204)
def two_factor_disable(body: PasswordConfirmBody, session: LoginSession = Depends(current_session),
                       db: Session = Depends(get_db)):
    user = session.user
    if twofactor.required_for(db, user):
        raise HTTPException(400, "Die Zwei-Faktor-Anmeldung ist Pflicht und lässt sich nicht abschalten.")
    if not auth.verify_password(user.password_hash, body.password):
        raise HTTPException(400, "Das Passwort ist falsch.")
    twofactor.disable(db, user, "Zwei-Faktor-Anmeldung abgeschaltet", user.username)
    db.commit()
