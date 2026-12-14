"""Übersicht, Protokoll, Module, Einstellungen, Hilfe und Angaben zur Installation."""

import os
import re
from functools import lru_cache
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from markdown_it import MarkdownIt
from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from certpilot import __version__
from certpilot.api import serialize
from certpilot.api.deps import FieldErrors, admin_session, current_session, username
from certpilot.api.fields import describe, parse_values
from certpilot.core import app_settings, certificates, formats, instances, mail, ssh_keys, status
from certpilot.core.events import record_event
from certpilot.db.models import Assignment, Event, LoginSession
from certpilot.db.session import get_db
from certpilot.modules.base import ModuleKind
from certpilot.modules.registry import get_registry

router = APIRouter(prefix="/api", dependencies=[Depends(current_session)])

EVENTS_LIMIT = 200


def first_steps(db: Session) -> list[dict]:
    """Checkliste „Erste Schritte“ für die Übersicht: was ist schon eingerichtet?"""
    settings = app_settings.load(db)
    certs = certificates.list_certificates(db)
    return [
        {"done": bool(settings.acme_email), "href": "/einstellungen",
         "title": "E-Mail-Adresse für Let's Encrypt festlegen",
         "text": "Unter Einstellungen. Dort auch: Testumgebung oder Produktion."},
        {"done": bool(instances.list_instances(db, ModuleKind.DNS)), "href": "/dns",
         "title": "DNS-Zugang eintragen",
         "text": "Zugangsdaten deines DNS-Anbieters (z. B. OVH), danach „Verbindung testen“."},
        {"done": any(c.current for c in certs), "href": "/zertifikate",
         "title": "Zertifikat anlegen",
         "text": "Domains und DNS-Zugang wählen; CertPilot holt es bei Let's Encrypt. Oder ein vorhandenes importieren."},
        {"done": bool(instances.list_instances(db, ModuleKind.TARGET)), "href": "/ziele",
         "title": "Ziele eintragen",
         "text": "Systeme, die Zertifikate bekommen (Apache, Securepoint, …)."},
        {"done": (db.scalar(select(func.count(Assignment.id))) or 0) > 0, "href": "/zertifikate",
         "title": "Zertifikate zuweisen",
         "text": "Beim Zertifikat „Zuweisung hinzufügen“: welches Zertifikat geht an welches Ziel, in welchem Format."},
    ]


@router.get("/overview")
def overview(db: Session = Depends(get_db)):
    settings = app_settings.load(db)
    checks = status.run_default_checks()
    certs = [serialize.certificate_summary(c, settings) for c in certificates.list_certificates(db)]
    # Zuerst die, die am dringendsten Aufmerksamkeit brauchen.
    certs.sort(key=lambda c: (not c["last_error"], c["current"]["days_left"] if c["current"] else -1))
    assignments = list(db.scalars(select(Assignment)))
    return {
        "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in checks],
        "all_ok": all(c.ok for c in checks),
        "steps": first_steps(db),
        "certificates": certs,
        "acme_server": settings.acme_server,
        "renew_days_before": settings.renew_days_before,
        "assignments": {
            "total": len(assignments),
            "failed": sum(1 for a in assignments if a.last_success is False or a.check_ok is False),
            "outdated": sum(1 for a in assignments
                            if a.certificate.current and a.deployed_version_id != a.certificate.current.id),
        },
    }


@router.get("/events")
def events(category: str | None = None, db: Session = Depends(get_db)):
    query = select(Event).order_by(Event.created_at.desc(), Event.id.desc()).limit(EVENTS_LIMIT)
    if category:
        query = query.where(Event.category == category)
    return {"limit": EVENTS_LIMIT, "events": [serialize.event_info(e) for e in db.scalars(query)]}


@router.get("/modules")
def modules():
    registry = get_registry()
    return {
        "dns": [serialize.module_info(m, with_fields=True) for m in registry.of_kind(ModuleKind.DNS)],
        "target": [serialize.module_info(m, with_fields=True) for m in registry.of_kind(ModuleKind.TARGET)],
        "errors": [{"kind": e.kind.value, "folder": e.folder, "message": e.message} for e in registry.errors],
        "formats": [{"id": f.id, "name": f.name, "description": f.description, "options": f.options}
                    for f in formats.all_formats()],
    }


@router.get("/system")
def system():
    checks = status.run_default_checks()
    database = next((c.detail for c in checks if c.name == "Datenbank" and c.ok), "")
    registry = get_registry()
    return {
        "version": __version__,
        "database": database.replace(" erreichbar", ""),
        "modules": sum(len(m) for m in registry.modules.values()),
        "formats": len(formats.all_formats()),
    }


# --- Einstellungen ------------------------------------------------------------------

def _settings_response(db: Session, values: dict | None = None) -> dict:
    return {
        "fields": describe(app_settings.AppSettings, values or app_settings.load(db).model_dump()),
        "ssh_key": ssh_keys.public_info(db, instances.get_box()),
    }


@router.get("/settings")
def get_settings_page(db: Session = Depends(get_db)):
    return _settings_response(db)


@router.put("/settings")
def save_settings(body: dict, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    data = parse_values(app_settings.AppSettings, body.get("values"))
    try:
        new = app_settings.AppSettings.model_validate(data)
    except ValidationError as exc:
        raise FieldErrors.from_validation(exc) from None
    changed = app_settings.save(db, new, username(session))
    db.commit()
    return _settings_response(db) | {"changed": changed}


# --- E-Mail-Benachrichtigung --------------------------------------------------------

def _mail_response(db: Session) -> dict:
    current = mail.load(db, instances.get_box())
    return {"fields": describe(mail.MailSettings, current.model_dump() | {"smtp_password": ""},
                               mail.stored_secrets(db))}


@router.get("/settings/mail")
def get_mail_settings(db: Session = Depends(get_db)):
    return _mail_response(db)


@router.put("/settings/mail")
def save_mail_settings(body: dict, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    box = instances.get_box()
    data = parse_values(mail.MailSettings, body.get("values"))
    # Leer gelassenes Passwort: das gespeicherte behalten (wie bei Zugangsdaten)
    if not data.get("smtp_password"):
        data["smtp_password"] = mail.load(db, box).smtp_password
    try:
        new = mail.MailSettings.model_validate(data)
    except ValidationError as exc:
        raise FieldErrors.from_validation(exc) from None
    if new.enabled and new.missing():
        raise FieldErrors({"smtp_host" if not new.smtp_host else "sender": new.missing()})
    mail.save(db, new, box, username(session))
    db.commit()
    return _mail_response(db)


@router.post("/settings/mail/test")
def test_mail(body: dict, session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    """Testmail an die angegebene Adresse oder an die eingetragenen Empfänger (gespeicherte Einstellungen)."""
    settings = mail.load(db, instances.get_box())
    to = mail.parse_addresses(str(body.get("to") or "")) or mail.parse_addresses(settings.recipients)
    if not to and session.user.email:
        to = [session.user.email]
    try:
        mail.send(settings, to, "[CertPilot] Testmail",
                  f"Diese Testmail hat {session.user.username} in CertPilot ausgelöst.\n\n"
                  f"Der Versand über {settings.smtp_host}:{settings.smtp_port} funktioniert.")
    except mail.MailError as exc:
        record_event(db, "mail", "test", False, f"Testmail fehlgeschlagen: {exc}", username(session))
        db.commit()
        return {"ok": False, "message": str(exc)}
    record_event(db, "mail", "test", True, f"Testmail an {', '.join(to)} verschickt", username(session))
    db.commit()
    return {"ok": True, "message": f"Testmail an {', '.join(to)} verschickt."}


# --- Hilfe ----------------------------------------------------------------------------

def docs_dir() -> Path:
    """Ordner mit der Doku: im Container /opt/certpilot/docs, sonst docs/ im Repository."""
    configured = os.environ.get("CERTPILOT_DOCS_DIR")
    if configured:
        return Path(configured)
    container = Path("/opt/certpilot/docs")
    if container.is_dir():
        return container
    return Path(__file__).resolve().parents[3] / "docs"


def heading_slug(text: str) -> str:
    """Anker einer Überschrift wie bei GitHub: „Sicherung und Wiederherstellung“ → sicherung-und-wiederherstellung."""
    return re.sub(r"[^\w\- ]", "", text.strip().lower()).replace(" ", "-")


def _heading_open(self, tokens, idx, options, env):
    """Überschriften bekommen eine id, damit Links wie bedienung.md#einstellungen an die Stelle springen."""
    slug = heading_slug(tokens[idx + 1].content)
    seen = env.setdefault("slugs", {})
    count = seen.get(slug, 0)
    seen[slug] = count + 1
    tokens[idx].attrSet("id", f"{slug}-{count}" if count else slug)
    return self.renderToken(tokens, idx, options, env)


@lru_cache
def _markdown() -> MarkdownIt:
    # HTML in den Doku-Dateien wird nicht übernommen (nur Markdown), die Ausgabe ist damit sicher.
    md = MarkdownIt("commonmark", {"html": False}).enable("table")
    md.add_render_rule("heading_open", _heading_open)
    return md


@router.get("/docs/{path:path}")
def help_page(path: str):
    """Eine Doku-Seite als HTML. Der Pfad bildet den Dateipfad unter docs/ ab."""
    root = docs_dir().resolve()
    target = (root / (path or "README.md")).resolve()
    # Nur Markdown-Dateien innerhalb von docs/ (kein ../ aus dem Ordner heraus).
    if target.suffix != ".md" or not target.is_relative_to(root) or not target.is_file():
        raise HTTPException(404, "Diese Hilfeseite gibt es nicht.")
    text = target.read_text(encoding="utf-8")
    title = next((line[2:].strip() for line in text.splitlines() if line.startswith("# ")), path)
    return {"path": str(target.relative_to(root)), "title": title, "html": _markdown().render(text, {})}
