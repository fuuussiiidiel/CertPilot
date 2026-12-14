"""Zertifikate: Liste, anlegen, importieren, Details, ausstellen, herunterladen."""

import io
import zipfile

from fastapi import APIRouter, Depends, Request
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from certpilot.api import serialize
from certpilot.api.deps import (FieldErrors, admin_session, bad_request, current_session, not_found, removal_report,
                               username)
from certpilot.core import app_settings, assignments, certificates, instances
from certpilot.core.certificates import KEY_TYPES, CertificateError
from certpilot.core.events import record_event
from certpilot.core.formats import render
from certpilot.core.jobs import deploy_key, get_runner, issue_key
from certpilot.db.models import Certificate, CertificateVersion, LoginSession
from certpilot.db.session import get_db
from certpilot.modules.base import ModuleKind

router = APIRouter(prefix="/api/certificates", dependencies=[Depends(current_session)])

EVENT_CATEGORY = "zertifikat"
# Größte erlaubte Upload-Datei; Zertifikate sind nur wenige Kilobyte groß.
MAX_UPLOAD_BYTES = 256 * 1024


class AcmeBody(BaseModel):
    name: str = ""
    domains: str = ""  # eine Domain je Zeile (oder durch Komma/Leerzeichen getrennt)
    key_type: str = "ec256"
    dns_instance_id: int | None = None
    auto_renew: bool = True
    issue_now: bool = False


class NotifyBody(BaseModel):
    failure: str = "default"
    success: str = "default"
    expiry: str = "default"
    recipients: str = ""


class DownloadBody(BaseModel):
    format: str = ""
    password: str = ""
    legacy: bool = False


def _load(db: Session, certificate_id: int) -> Certificate:
    cert = db.get(Certificate, certificate_id)
    if cert is None:
        raise not_found()
    return cert


def _detail(db: Session, cert: Certificate) -> dict:
    from certpilot.core import mail

    data = serialize.certificate_detail(cert, app_settings.load(db))
    settings = mail.load(db, instances.get_box())
    data["notify_defaults"] = {"enabled": settings.enabled, "failure": settings.on_failure,
                               "success": settings.on_success, "expiry": settings.on_expiry,
                               "recipients": settings.recipients}
    return data


def _apply_acme(db: Session, cert: Certificate, body: AcmeBody) -> None:
    """Werte prüfen und übernehmen (anlegen und ändern)."""
    cert.name = certificates.check_name(db, body.name, cert if cert.id else None)
    cert.domains = certificates.parse_domains(body.domains)
    if body.key_type not in KEY_TYPES:
        raise CertificateError("Ungültiger Schlüsseltyp.")
    cert.key_type = body.key_type
    dns = instances.get_instance(db, ModuleKind.DNS, body.dns_instance_id or 0)
    if dns is None:
        raise CertificateError("Bitte einen DNS-Zugang auswählen (zuerst unter „DNS-Zugänge“ anlegen).")
    cert.dns_instance = dns
    cert.auto_renew = body.auto_renew


async def _read_upload(form, name: str) -> bytes:
    upload = form.get(name)
    if upload is None or isinstance(upload, str):
        return b""
    data = await upload.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise CertificateError("Die hochgeladene Datei ist zu groß.")
    return data


async def _bundle_from_form(form):
    """Import: entweder PFX-Datei oder Zertifikat + Schlüssel (+ Kette)."""
    password = str(form.get("password", ""))
    pfx = await _read_upload(form, "pfx_file")
    if pfx:
        return certificates.bundle_from_pkcs12(pfx, password)
    return certificates.bundle_from_files(
        await _read_upload(form, "cert_file"), await _read_upload(form, "key_file"),
        await _read_upload(form, "chain_file"), password)


@router.get("")
def list_certificates(db: Session = Depends(get_db)):
    settings = app_settings.load(db)
    return [serialize.certificate_summary(c, settings) for c in certificates.list_certificates(db)]


@router.get("/options")
def options(db: Session = Depends(get_db)):
    """Auswahllisten für das Formular: Schlüsseltypen und DNS-Zugänge."""
    settings = app_settings.load(db)
    return {
        "key_types": [{"value": k, "label": v} for k, v in KEY_TYPES.items()],
        "dns_instances": [{"value": i.id, "label": i.name} for i in instances.list_instances(db, ModuleKind.DNS)],
        "acme_server": settings.acme_server,
        "acme_email": settings.acme_email,
        "renew_days_before": settings.renew_days_before,
    }


@router.post("", status_code=201)
def create(body: AcmeBody, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    cert = Certificate(source="acme", domains=[])
    try:
        _apply_acme(db, cert, body)
    except CertificateError as exc:
        raise bad_request(str(exc)) from None
    cert.folder = certificates.unique_folder(db, cert.name)
    db.add(cert)
    db.flush()
    record_event(db, EVENT_CATEGORY, "angelegt", True,
                 f"„{cert.name}“ angelegt ({', '.join(cert.domains)})", username(session))
    db.commit()
    if body.issue_now:
        get_runner().submit_issue(cert.id, username(session), "neu angelegt")
    return _detail(db, cert)


@router.post("/import", status_code=201)
async def import_new(request: Request, session: LoginSession = Depends(current_session),
                     db: Session = Depends(get_db)):
    form = await request.form()
    try:
        name = certificates.check_name(db, str(form.get("name", "")))
        bundle = await _bundle_from_form(form)
    except CertificateError as exc:
        raise bad_request(str(exc)) from None
    cert = Certificate(name=name, source="import", domains=bundle.names, key_type="", auto_renew=False,
                       folder=certificates.unique_folder(db, name))
    db.add(cert)
    db.flush()
    version = certificates.add_version(db, cert, bundle, "import", instances.get_box())
    record_event(db, EVENT_CATEGORY, "importiert", True,
                 f"„{cert.name}“ importiert, gültig bis {version.not_after:%d.%m.%Y}", username(session),
                 {"fingerprint_sha256": version.fingerprint_sha256, "domains": version.names})
    db.commit()
    return _detail(db, cert)


@router.get("/{certificate_id}")
def get_one(certificate_id: int, db: Session = Depends(get_db)):
    return _detail(db, _load(db, certificate_id))


@router.put("/{certificate_id}")
def update(certificate_id: int, body: AcmeBody, session: LoginSession = Depends(current_session),
           db: Session = Depends(get_db)):
    cert = _load(db, certificate_id)
    try:
        if cert.source == "acme":
            _apply_acme(db, cert, body)
        else:
            cert.name = certificates.check_name(db, body.name, cert)
    except CertificateError as exc:
        db.rollback()
        raise bad_request(str(exc)) from None
    record_event(db, EVENT_CATEGORY, "geaendert", True, f"„{cert.name}“ geändert", username(session))
    db.commit()
    return _detail(db, cert)


@router.put("/{certificate_id}/notifications")
def save_notifications(certificate_id: int, body: NotifyBody, session: LoginSession = Depends(current_session),
                       db: Session = Depends(get_db)):
    """E-Mail-Benachrichtigung für dieses Zertifikat übersteuern."""
    from certpilot.core import mail, notify

    cert = _load(db, certificate_id)
    choices = {"failure": body.failure, "success": body.success, "expiry": body.expiry}
    if any(value not in notify.CHOICES for value in choices.values()):
        raise bad_request("Ungültige Auswahl.")
    try:
        recipients = mail.check_addresses(body.recipients)
    except ValueError as exc:
        raise FieldErrors({"recipients": str(exc)}) from None
    for event, value in choices.items():
        setattr(cert, f"notify_{event}", value)
    cert.notify_recipients = recipients
    record_event(db, EVENT_CATEGORY, "geaendert", True, f"„{cert.name}“: Benachrichtigung geändert",
                 username(session))
    db.commit()
    return _detail(db, cert)


@router.post("/{certificate_id}/import")
async def import_version(request: Request, certificate_id: int, session: LoginSession = Depends(current_session),
                         db: Session = Depends(get_db)):
    """Neue Version für ein importiertes Zertifikat hochladen (z. B. nach Verlängerung beim Anbieter)."""
    form = await request.form()
    cert = _load(db, certificate_id)
    try:
        if cert.source != "import":
            raise CertificateError("Neue Versionen gibt es nur für importierte Zertifikate.")
        bundle = await _bundle_from_form(form)
    except CertificateError as exc:
        raise bad_request(str(exc)) from None
    version = certificates.add_version(db, cert, bundle, "import", instances.get_box())
    cert.domains = bundle.names
    record_event(db, EVENT_CATEGORY, "importiert", True,
                 f"„{cert.name}“: neue Version importiert, gültig bis {version.not_after:%d.%m.%Y}",
                 username(session), {"fingerprint_sha256": version.fingerprint_sha256})
    db.commit()
    return _detail(db, cert)


@router.post("/{certificate_id}/issue", status_code=202)
def issue_now(certificate_id: int, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
    cert = _load(db, certificate_id)
    if cert.source != "acme":
        raise bad_request("Importierte Zertifikate werden nicht ausgestellt.")
    get_runner().submit_issue(cert.id, username(session), "manuell gestartet")
    return _detail(db, cert)


@router.delete("/{certificate_id}")
def delete(certificate_id: int, remove_files: bool = False, session: LoginSession = Depends(current_session),
           db: Session = Depends(get_db)):
    """Löscht das Zertifikat mit Versionen und Zuweisungen; remove_files=true: vorher die Dateien der Zuweisungen
    auf den Zielen entfernen."""
    cert = _load(db, certificate_id)
    if get_runner().is_active(issue_key(cert.id)) or any(
            get_runner().is_active(deploy_key(a.id)) for a in cert.assignments):
        raise bad_request("Bitte warten, bis die laufende Aufgabe beendet ist.")
    try:
        removed = assignments.cleanup_all(db, list(cert.assignments)) if remove_files else {}
    except assignments.CleanupError as exc:
        raise bad_request(f"{exc} Es wurde nichts gelöscht.") from None
    for a in list(cert.assignments):
        assignments.delete(db, a, username(session), removed.get(a.id))
    db.flush()
    db.expire(cert, ["assignments"])
    record_event(db, EVENT_CATEGORY, "geloescht", True, f"„{cert.name}“ gelöscht (mit allen Versionen)",
                 username(session))
    certificates.remove_archive(cert)
    db.delete(cert)
    db.commit()
    return removal_report(removed)


@router.post("/{certificate_id}/versions/{version_id}/download")
def download(certificate_id: int, version_id: int, body: DownloadBody,
             session: LoginSession = Depends(admin_session), db: Session = Depends(get_db)):
    """Eine Version in einem Format der Formatbibliothek herunterladen (enthält den privaten Schlüssel).

    Nur für Administratoren.
    """
    cert = _load(db, certificate_id)
    version = db.get(CertificateVersion, version_id)
    if version is None or version.certificate_id != cert.id:
        raise not_found()
    try:
        files = render(body.format, certificates.version_bundle(version, instances.get_box()),
                       {"password": body.password, "legacy": body.legacy})
    except KeyError:
        raise bad_request("Unbekanntes Format.") from None
    except ValueError as exc:
        raise bad_request(str(exc)) from None
    record_event(db, EVENT_CATEGORY, "heruntergeladen", True,
                 f"„{cert.name}“ (Version {version.id}) als {body.format} heruntergeladen", username(session))
    db.commit()
    if len(files) == 1:
        filename, content = next(iter(files.items()))
        filename = f"{cert.folder}-{filename}"
        media_type = "application/octet-stream"
    else:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
            for name, data in files.items():
                archive.writestr(name, data)
        filename, content, media_type = f"{cert.folder}-v{version.id}.zip", buffer.getvalue(), "application/zip"
    return Response(content, media_type=media_type,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})
