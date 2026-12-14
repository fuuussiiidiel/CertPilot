"""Zuweisungen speichern und laden (welches Zertifikat geht an welches Ziel, und wie)."""

from sqlalchemy import select
from sqlalchemy.orm import Session

from certpilot.core import instances
from certpilot.core.crypto import SecretBox
from certpilot.core.events import record_event
from certpilot.core.instances import InstanceError, decrypt_secrets, encrypt_secrets
from certpilot.db.models import Assignment, Certificate, CertificateVersion, ModuleInstance
from certpilot.modules.base import ModuleKind, Result, TargetModule
from certpilot.modules.fields import ModuleConfig

EVENT_CATEGORY = "zuweisung"


def target_class(target: ModuleInstance) -> type[TargetModule]:
    cls = instances.module_class(target)
    if cls is None or not issubclass(cls, TargetModule):
        raise InstanceError(f"Das Modul „{target.module_id}“ von „{target.name}“ ist nicht vorhanden.")
    return cls


def build(db: Session, assignment: Assignment, box: SecretBox | None = None) -> tuple[TargetModule, ModuleConfig]:
    """Zielmodul (mit Verbindungsdaten) und entschlüsselte Zuweisungsfelder."""
    box = box or instances.get_box()
    module = instances.build_module(assignment.target, box, db=db)
    config = decrypt_secrets(type(module).Assignment, assignment.config, box)
    return module, config


def save(db: Session, *, certificate: Certificate, target: ModuleInstance, label: str, config: ModuleConfig,
         auto_deploy: bool, username: str, assignment: Assignment | None = None,
         box: SecretBox | None = None) -> Assignment:
    """Legt eine Zuweisung an oder ändert sie. Prüft vorher die Regeln des Zielmoduls."""
    if target.kind != ModuleKind.TARGET.value:
        raise InstanceError("Ungültiges Ziel.")
    cls = target_class(target)
    probe = instances.build_module(target, box)
    problems = probe.validate_assignment(config)  # type: ignore[attr-defined]
    if problems:
        raise InstanceError(" ".join(problems))
    stored = encrypt_secrets(config, box or instances.get_box())
    label = label.strip()[:100]
    if assignment is None:
        assignment = Assignment(certificate=certificate, target=target, label=label, config=stored,
                                auto_deploy=auto_deploy)
        db.add(assignment)
        action = "angelegt"
    else:
        changed_target = assignment.config != stored
        assignment.label, assignment.config, assignment.auto_deploy = label, stored, auto_deploy
        if changed_target:
            # Andere Pfade oder ein anderes Format: beim nächsten Mal neu verteilen.
            assignment.deployed_version_id = None
        action = "geaendert"
    name = f"{target.name} – {label}" if label else target.name
    record_event(db, EVENT_CATEGORY, action, True, f"„{certificate.name}“ → „{name}“ ({cls.name}) {action}",
                 username)
    return assignment


class CleanupError(InstanceError):
    """Dateien konnten nicht vom Ziel entfernt werden; es wurde nichts gelöscht."""

    def __init__(self, message: str, details: list[str]):
        super().__init__(message)
        self.details = details


def can_cleanup(assignment: Assignment) -> bool:
    cls = instances.module_class(assignment.target)
    return cls is not None and issubclass(cls, TargetModule) and cls.supports_cleanup


def cleanup(db: Session, assignment: Assignment, box: SecretBox | None = None) -> Result:
    """Entfernt die Dateien der Zuweisung (und den leeren Zielordner) vom Ziel."""
    if not can_cleanup(assignment):
        return Result(False, f"Das Zielmodul von „{assignment.target.name}“ kann keine Dateien entfernen.")
    box = box or instances.get_box()
    try:
        module, config = build(db, assignment, box)
        # Dateinamen hängen nur von Format und Präfix ab; die verteilte Version genügt.
        version = (db.get(CertificateVersion, assignment.deployed_version_id) if assignment.deployed_version_id
                   else assignment.certificate.current)
        from certpilot.core.certificates import version_bundle

        bundle = version_bundle(version, box) if version is not None else None
        return module.cleanup(bundle, config)
    except Exception as exc:  # Modulfehler sollen das Löschen sauber abbrechen
        return Result(False, f"Fehler im Modul: {exc.__class__.__name__}: {exc}")


def cleanup_all(db: Session, items: list[Assignment]) -> dict[int, Result]:
    """cleanup() für mehrere Zuweisungen. Bricht beim ersten Fehler mit CleanupError ab."""
    results = {}
    box = instances.get_box()
    for assignment in items:
        if not can_cleanup(assignment):
            continue
        result = cleanup(db, assignment, box)
        if not result.ok:
            raise CleanupError(f"„{assignment.certificate.name}“ → „{assignment.display_name}“: {result.message}",
                               list(result.details))
        results[assignment.id] = result
    return results


def delete(db: Session, assignment: Assignment, username: str, removed: Result | None = None) -> None:
    """Löscht die Zuweisung. removed: Ergebnis von cleanup(), falls die Dateien entfernt wurden."""
    text = f"„{assignment.certificate.name}“ → „{assignment.display_name}“ gelöscht"
    details = None
    if removed is not None:
        text += f"; auf dem Ziel: {removed.message}"
        details = {"dateien_entfernt": True, "schritte": list(removed.details)}
    record_event(db, EVENT_CATEGORY, "geloescht", True, text, username, details)
    db.delete(assignment)


def for_target(db: Session, target_id: int) -> list[Assignment]:
    return list(db.scalars(select(Assignment).where(Assignment.target_id == target_id).order_by(Assignment.id)))


def pending(db: Session) -> list[Assignment]:
    """Zuweisungen mit automatischer Verteilung, bei denen die aktuelle Version noch nicht verteilt ist."""
    result = []
    for assignment in db.scalars(select(Assignment).where(Assignment.auto_deploy.is_(True)).order_by(Assignment.id)):
        current = assignment.certificate.current
        if current is not None and assignment.deployed_version_id != current.id:
            result.append(assignment)
    return result
