"""Speichern und Laden von Modulinstanzen, inklusive Verschlüsselung der Geheimnisse."""

from pathlib import Path

from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

from certpilot.core.crypto import SecretBox
from certpilot.core.events import record_event
from certpilot.db.models import ModuleInstance
from certpilot.modules.base import BaseModule, ModuleContext, ModuleKind
from certpilot.modules.fields import ModuleConfig, secret_field_names
from certpilot.modules.registry import get_registry
from certpilot.settings import get_settings


class InstanceError(Exception):
    """Fehler, der so in der Oberfläche angezeigt werden darf."""


def get_box() -> SecretBox:
    return SecretBox(get_settings().secret_key.get_secret_value())


def encrypt_secrets(model: ModuleConfig, box: SecretBox) -> dict:
    """Modell -> JSON für die Datenbank; Geheimnisse verschlüsselt."""
    data = model.model_dump(mode="json")
    for name in secret_field_names(type(model)):
        if data.get(name):
            data[name] = box.encrypt(data[name])
    return data


def decrypt_secrets(model_cls: type[ModuleConfig], stored: dict, box: SecretBox) -> ModuleConfig:
    """JSON aus der Datenbank -> Modell; Geheimnisse entschlüsselt."""
    data = dict(stored)
    for name in secret_field_names(model_cls):
        if data.get(name):
            data[name] = box.decrypt(data[name])
    return model_cls.model_validate(data)


def list_instances(db: Session, kind: ModuleKind) -> list[ModuleInstance]:
    return list(db.scalars(select(ModuleInstance).where(ModuleInstance.kind == kind.value)
                           .order_by(ModuleInstance.name)))


def get_instance(db: Session, kind: ModuleKind, instance_id: int) -> ModuleInstance | None:
    inst = db.get(ModuleInstance, instance_id)
    return inst if inst and inst.kind == kind.value else None


def module_class(instance: ModuleInstance) -> type[BaseModule] | None:
    return get_registry().get(ModuleKind(instance.kind), instance.module_id)


def work_dir(instance: ModuleInstance) -> Path:
    """Arbeitsordner einer Instanz, z. B. für Sicherungen: data/module/<art>/<id>/"""
    path = get_settings().data_dir / "module" / instance.kind / str(instance.id)
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    return path


def build_module(instance: ModuleInstance, box: SecretBox | None = None, db: Session | None = None) -> BaseModule:
    """Erzeugt das Modulobjekt mit entschlüsselter Konfiguration.

    Mit db bekommt das Modul Zugriff auf den SSH-Schlüssel von CertPilot
    (wird erst bei Bedarf geladen bzw. erzeugt).
    """
    cls = module_class(instance)
    if cls is None:
        raise InstanceError(f"Modul „{instance.module_id}“ ist nicht (mehr) vorhanden.")
    box = box or get_box()
    config = decrypt_secrets(cls.Config, instance.config, box)
    ssh_key = None
    if db is not None:
        from certpilot.core import ssh_keys

        def ssh_key() -> str:
            return ssh_keys.private_key_pem(db, box)
    return cls(config, ModuleContext(instance_name=instance.name, work_dir=work_dir(instance),
                                     ssh_private_key=ssh_key))


def save_instance(
    db: Session,
    *,
    kind: ModuleKind,
    module_cls: type[BaseModule],
    name: str,
    config: ModuleConfig,
    username: str,
    instance: ModuleInstance | None = None,
    box: SecretBox | None = None,
) -> ModuleInstance:
    """Legt eine Instanz an oder ändert sie. Prüft Name und Modulregeln vorher."""
    name = name.strip()
    if not name:
        raise InstanceError("Der Name darf nicht leer sein.")
    duplicate = db.scalar(select(ModuleInstance).where(
        ModuleInstance.kind == kind.value, ModuleInstance.name == name))
    if duplicate is not None and duplicate is not instance:
        raise InstanceError(f"Es gibt bereits einen Eintrag mit dem Namen „{name}“.")

    probe = module_cls(config, ModuleContext(instance_name=name, work_dir=Path("/nonexistent")))
    problems = probe.validate_config()
    if problems:
        raise InstanceError(" ".join(problems))

    stored = encrypt_secrets(config, box or get_box())
    if instance is None:
        instance = ModuleInstance(kind=kind.value, module_id=module_cls.id, name=name, config=stored, enabled=True)
        db.add(instance)
        action, text = "angelegt", f"„{name}“ ({module_cls.name}) angelegt"
    else:
        secrets = secret_field_names(type(config))
        changed = ({k: v for k, v in instance.config.items() if k not in secrets}
                   != {k: v for k, v in stored.items() if k not in secrets})
        instance.name, instance.config = name, stored
        action, text = "geaendert", f"„{name}“ ({module_cls.name}) geändert"
        if changed and kind == ModuleKind.TARGET:
            # Anderer Host, Port, Dienst usw.: Der verteilte Stand gilt nicht mehr als sicher vorhanden,
            # also alle Zuweisungen beim nächsten Lauf neu verteilen. Ein neues Passwort allein zählt nicht.
            from certpilot.core import assignments as assignment_store

            reset = assignment_store.for_target(db, instance.id)
            for item in reset:
                item.deployed_version_id = None
            if reset:
                text += f"; {len(reset)} Zuweisung(en) werden neu verteilt"
    record_event(db, kind.value, action, True, text, username)
    return instance


def delete_instance(db: Session, instance: ModuleInstance, username: str, removed: dict | None = None) -> None:
    """Löscht eine Instanz. Ein Ziel wird mit allen seinen Zuweisungen gelöscht.

    removed: Ergebnisse von assignments.cleanup_all(), falls die Dateien auf dem
    Ziel vorher entfernt wurden (Zuweisungs-ID → Ergebnis), fürs Protokoll.
    """
    from certpilot.core import assignments as assignment_store
    from certpilot.core.certificates import certificates_using_dns

    removed = removed or {}
    for item in assignment_store.for_target(db, instance.id):
        assignment_store.delete(db, item, username, removed.get(item.id))
    users = certificates_using_dns(db, instance.id)
    if users:
        names = ", ".join(f"„{c.name}“" for c in users)
        raise InstanceError(f"„{instance.name}“ wird noch von diesen Zertifikaten verwendet: {names}. "
                            "Bitte dort zuerst einen anderen DNS-Zugang wählen.")
    record_event(db, instance.kind, "geloescht", True, f"„{instance.name}“ gelöscht", username)
    db.delete(instance)


def remove_work_dir(kind: ModuleKind, instance_id: int) -> None:
    """Arbeitsordner einer gelöschten Instanz entfernen (Sicherungen, known_hosts)."""
    import shutil

    shutil.rmtree(get_settings().data_dir / "module" / kind.value / str(instance_id), ignore_errors=True)


def merge_secrets(model_cls: type[ModuleConfig], form_data: dict, stored: dict, box: SecretBox) -> dict:
    """Beim Bearbeiten: leer gelassene Geheimnisfelder behalten ihren bisherigen Wert."""
    data = dict(form_data)
    for name in secret_field_names(model_cls):
        if not data.get(name) and stored.get(name):
            data[name] = box.decrypt(stored[name])
    return data


def validation_messages(exc: ValidationError) -> dict[str, str]:
    """Pydantic-Fehler -> {Feldname: verständliche deutsche Meldung}."""
    texts = {
        "missing": "Pflichtfeld",
        "string_too_short": "Darf nicht leer sein",
        "int_parsing": "Bitte eine ganze Zahl eingeben",
        "int_type": "Bitte eine ganze Zahl eingeben",
        "greater_than_equal": "Wert ist zu klein",
        "less_than_equal": "Wert ist zu groß",
        "literal_error": "Ungültige Auswahl",
        "bool_parsing": "Ungültiger Wert",
        "extra_forbidden": "Unbekanntes Feld",
    }
    result = {}
    for err in exc.errors():
        name = str(err["loc"][0]) if err["loc"] else "_"
        result[name] = texts.get(err["type"], err["msg"])
    return result
