"""Ablauf einer Ausstellung: Einstellungen lesen, lego aufrufen, Version speichern, protokollieren.

Läuft im Hintergrund (core/jobs.py), weil die DNS-Prüfung einige Minuten
dauern kann. Das Ergebnis steht danach im Protokoll und beim Zertifikat.
"""

import logging
from datetime import datetime, timezone

from sqlalchemy.orm import Session

from certpilot.core import acme, app_settings, instances
from certpilot.core.app_settings import ACME_SERVERS
from certpilot.core.certificates import CertificateError, add_version
from certpilot.core.events import record_event
from certpilot.db.models import Certificate, CertificateVersion
from certpilot.modules.base import DnsModule
from certpilot.settings import get_settings

EVENT_CATEGORY = "zertifikat"


def build_request(db: Session, certificate: Certificate) -> acme.AcmeRequest:
    """Stellt alles zusammen, was lego braucht. Wirft CertificateError mit verständlicher Meldung."""
    settings = app_settings.load(db)
    if not settings.acme_email:
        raise CertificateError("Unter Einstellungen ist keine E-Mail-Adresse für Let's Encrypt eingetragen.")
    if certificate.dns_instance is None:
        raise CertificateError("Für dieses Zertifikat ist kein DNS-Zugang ausgewählt.")
    module = instances.build_module(certificate.dns_instance)
    if not isinstance(module, DnsModule):
        raise CertificateError(f"„{certificate.dns_instance.name}“ ist kein DNS-Zugang.")
    return acme.AcmeRequest(
        domains=list(certificate.domains),
        email=settings.acme_email,
        server_url=ACME_SERVERS[settings.acme_server],
        key_type=certificate.key_type,
        dns_provider=module.lego_provider,
        dns_environment=module.lego_environment(),
        dns_resolvers=settings.resolver_list(),
    )


def issue_certificate(db: Session, certificate: Certificate, username: str | None, reason: str) -> CertificateVersion | None:
    """Stellt ein Zertifikat aus und speichert es als neue Version. Committet selbst.

    Gibt die neue Version zurück, bei einem Fehler None (Fehler steht dann in
    certificate.last_error und im Protokoll).
    """
    settings = get_settings()
    previous_error = bool(certificate.last_error)
    certificate.last_attempt_at = datetime.now(timezone.utc)
    server = app_settings.load(db).acme_server
    try:
        request = build_request(db, certificate)
        bundle = acme.issue(
            request,
            lego_binary=settings.lego_binary,
            lego_root=settings.data_dir / "lego",
            log_dir=settings.logs_dir / "lego",
            certificate_id=certificate.id,
            log_name=certificate.folder,
        )
        version = add_version(db, certificate, bundle, f"acme-{server}", instances.get_box())
    except Exception as exc:  # jeder Fehler soll protokolliert werden, nicht den Hintergrundlauf beenden
        db.rollback()
        certificate = db.get(Certificate, certificate.id)
        certificate.last_attempt_at = datetime.now(timezone.utc)
        message = str(exc) if isinstance(exc, CertificateError) else f"{exc.__class__.__name__}: {exc}"
        log = getattr(exc, "log", "")
        certificate.last_error = message + (f"\n\n{log}" if log else "")
        record_event(db, EVENT_CATEGORY, "ausstellung", False,
                     f"„{certificate.name}“: {message}", username, {"anlass": reason})
        db.commit()
        _notify(db, certificate, False, message, previous_error, username is None)
        return None
    certificate.last_error = None
    record_event(
        db, EVENT_CATEGORY, "ausstellung", True,
        f"„{certificate.name}“ ausgestellt ({'Test' if server == 'staging' else 'Produktion'}), "
        f"gültig bis {version.not_after:%d.%m.%Y}",
        username,
        {"anlass": reason, "fingerprint_sha256": version.fingerprint_sha256, "domains": version.names},
    )
    db.commit()
    _notify(db, certificate, True, f"Gültig bis {version.not_after:%d.%m.%Y}, Domains: {', '.join(version.names)}.",
            previous_error, username is None)
    return version


def _notify(db: Session, certificate: Certificate, ok: bool, message: str, previous_error: bool,
            automatic: bool) -> None:
    """E-Mail-Benachrichtigung; ein Fehler dabei darf das Ergebnis der Ausstellung nie ändern."""
    from certpilot.core import notify

    try:
        notify.renewal_finished(db, certificate, ok, message, previous_error, automatic)
    except Exception:
        db.rollback()
        logging.getLogger(__name__).exception("Benachrichtigung nach der Ausstellung fehlgeschlagen")
