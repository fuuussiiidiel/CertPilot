"""Sicherungen: anlegen, auflisten, herunterladen, löschen (nur Administratoren).

Einspielen geht bewusst nur auf der Kommandozeile (certpilot sicherung-einspielen),
weil dabei alle Daten ersetzt werden.
"""

import os

from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy.orm import Session

from certpilot.api.deps import admin_session, bad_request, username
from certpilot.api.serialize import iso
from certpilot.core import app_settings, backup
from certpilot.core.events import record_event
from certpilot.core.status import check_directory
from certpilot.db.models import LoginSession
from certpilot.db.session import get_db

router = APIRouter(prefix="/api/backups", tags=["sicherung"])


def _file(f: backup.BackupFile) -> dict:
    return {"name": f.name, "size": f.size, "created_at": iso(f.created_at), "automatic": f.automatic}


@router.get("")
def list_backups(db: Session = Depends(get_db), _: LoginSession = Depends(admin_session)):
    path = backup.backups_dir()
    folder = check_directory("Ordner backups", path)
    usable = path.is_dir() and os.access(path, os.W_OK)
    settings = app_settings.load(db)
    return {
        # ok: Sicherungen lassen sich ablegen; detail: Hinweis, falls die Ordnerprüfung etwas bemängelt
        "folder": {"ok": usable, "detail": "" if folder.ok else folder.detail},
        "daily": settings.backup_daily,
        "keep": settings.backup_keep,
        "files": [_file(f) for f in backup.list_files()],
    }


@router.post("", status_code=201)
def create_backup(session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    try:
        saved = backup.save(db)
    except backup.BackupError as exc:
        raise bad_request(str(exc)) from None
    record_event(db, "sicherung", "erstellt", True, f"Sicherung {saved.name} erstellt", username(session))
    db.commit()
    return _file(saved)


@router.post("/{name}/download")
def download(name: str, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    try:
        path = backup.path_of(name)
    except backup.BackupError as exc:
        raise bad_request(str(exc)) from None
    record_event(db, "sicherung", "heruntergeladen", True, f"Sicherung {name} heruntergeladen", username(session))
    db.commit()
    return Response(path.read_bytes(), media_type="application/gzip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.delete("/{name}")
def delete(name: str, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    try:
        path = backup.path_of(name)
    except backup.BackupError as exc:
        raise bad_request(str(exc)) from None
    path.unlink()
    record_event(db, "sicherung", "geloescht", True, f"Sicherung {name} gelöscht", username(session))
    db.commit()
    return {"ok": True}
