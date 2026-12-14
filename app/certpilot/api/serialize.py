"""Wandelt Datenbankobjekte und Module in JSON-fähige Dictionaries um.

Geheimnisse und private Schlüssel kommen hier nie vor.
"""

from datetime import datetime

from certpilot.api.fields import describe
from certpilot.core import assignments, certificates
from certpilot.core.jobs import check_key, deploy_key, get_runner, issue_key
from certpilot.db.models import Assignment, Certificate, CertificateVersion, Deployment, Event, ModuleInstance
from certpilot.modules.base import BaseModule, ModuleKind, TargetModule
from certpilot.modules.fields import secret_field_names


def iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


# --- Module -------------------------------------------------------------------

def module_info(cls: type[BaseModule], with_fields: bool = False) -> dict:
    data = {
        "id": cls.id,
        "kind": cls.kind.value,
        "name": cls.name,
        "description": cls.description,
        "version": cls.version,
        "docs": cls.docs,
        "uses_ssh": cls.uses_ssh,
    }
    if issubclass(cls, TargetModule):
        data["supports_dry_run"] = cls.supports_dry_run
        data["supports_rollback"] = cls.supports_rollback
        data["supports_cleanup"] = cls.supports_cleanup
    if with_fields:
        data["fields"] = describe(cls.Config)
        if issubclass(cls, TargetModule):
            data["assignment_fields"] = describe(cls.Assignment)
    return data


def visible_values(model, stored: dict) -> dict:
    """Gespeicherte Werte ohne Geheimnisse."""
    hidden = secret_field_names(model)
    return {k: v for k, v in stored.items() if k not in hidden}


def stored_secrets(model, stored: dict) -> set[str]:
    return {n for n in secret_field_names(model) if stored.get(n)}


# --- Instanzen (Ziele, DNS-Zugänge) ---------------------------------------------

def instance_summary(inst: ModuleInstance, cls: type[BaseModule] | None) -> dict:
    return {
        "id": inst.id,
        "kind": inst.kind,
        "name": inst.name,
        "module_id": inst.module_id,
        "module_name": cls.name if cls else None,
        "module_missing": cls is None,
        "updated_at": iso(inst.updated_at),
    }


# --- Zertifikate -----------------------------------------------------------------

def version_info(v: CertificateVersion) -> dict:
    return {
        "id": v.id,
        "created_at": iso(v.created_at),
        "origin": v.origin,
        "names": v.names,
        "serial": v.serial,
        "issuer": v.issuer,
        "not_before": iso(v.not_before),
        "not_after": iso(v.not_after),
        "fingerprint_sha256": v.fingerprint_sha256,
        "days_left": certificates.days_left(v),
    }


def certificate_summary(cert: Certificate, settings) -> dict:
    current = cert.current
    return {
        "id": cert.id,
        "name": cert.name,
        "source": cert.source,
        "domains": cert.domains,
        "key_type": cert.key_type,
        "auto_renew": cert.auto_renew,
        "dns_instance_id": cert.dns_instance_id,
        "dns_instance_name": cert.dns_instance.name if cert.dns_instance else None,
        "folder": cert.folder,
        "last_attempt_at": iso(cert.last_attempt_at),
        "last_error": cert.last_error,
        "running": get_runner().is_active(issue_key(cert.id)),
        "renewal_reason": certificates.renewal_reason(cert, settings) if cert.source == "acme" else None,
        "current": version_info(current) if current else None,
        "assignment_count": len(cert.assignments),
    }


def certificate_detail(cert: Certificate, settings) -> dict:
    data = certificate_summary(cert, settings)
    data["notify"] = {"failure": cert.notify_failure, "success": cert.notify_success, "expiry": cert.notify_expiry,
                      "recipients": cert.notify_recipients}
    data["versions"] = [version_info(v) for v in cert.versions]
    data["assignments"] = [assignment_summary(a) for a in cert.assignments]
    return data


# --- Zuweisungen und Verteilungen --------------------------------------------------

def assignment_summary(a: Assignment) -> dict:
    current = a.certificate.current
    return {
        "id": a.id,
        "label": a.label,
        "display_name": a.display_name,
        "certificate_id": a.certificate_id,
        "certificate_name": a.certificate.name,
        "target_id": a.target_id,
        "target_name": a.target.name,
        "target_module_id": a.target.module_id,
        "auto_deploy": a.auto_deploy,
        "deployed_version_id": a.deployed_version_id,
        "up_to_date": current is not None and a.deployed_version_id == current.id,
        "last_attempt_at": iso(a.last_attempt_at),
        "last_success": a.last_success,
        "last_message": a.last_message,
        "running": get_runner().is_active(deploy_key(a.id)) or get_runner().is_active(check_key(a.id)),
        "check_at": iso(a.check_at),
        "check_ok": a.check_ok,
        "check_message": a.check_message,
        "can_cleanup": assignments.can_cleanup(a),
    }


def deployment_info(d: Deployment) -> dict:
    return {
        "id": d.id,
        "version_id": d.version_id,
        "started_at": iso(d.started_at),
        "finished_at": iso(d.finished_at),
        "dry_run": d.dry_run,
        "success": d.success,
        "rolled_back": d.rolled_back,
        "username": d.username,
        "reason": d.reason,
        "message": d.message,
        "steps": d.steps or [],
    }


# --- Protokoll ---------------------------------------------------------------------

def event_info(e: Event) -> dict:
    return {
        "id": e.id,
        "created_at": iso(e.created_at),
        "category": e.category,
        "action": e.action,
        "success": e.success,
        "username": e.username,
        "message": e.message,
    }


def kind_of(value: str) -> ModuleKind:
    return ModuleKind(value)
