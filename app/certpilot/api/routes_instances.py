"""Modulinstanzen: DNS-Zugänge (/api/dns) und Ziele (/api/targets).

Beide funktionieren gleich, deshalb erzeugt make_router() die Endpunkte für eine
Modulart. Welche Felder es gibt, beschreibt das Config-Modell des Moduls.
"""

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import ValidationError
from sqlalchemy.orm import Session

from certpilot.api import serialize
from certpilot.api.deps import FieldErrors, bad_request, current_session, not_found, removal_report, username
from certpilot.api.fields import admin_only_changes, describe, parse_values
from certpilot.core import assignments, instances, ssh_keys
from certpilot.core.events import record_event
from certpilot.core.jobs import deploy_key, get_runner
from certpilot.db.models import LoginSession, ModuleInstance
from certpilot.db.session import get_db
from certpilot.modules.base import BaseModule, ModuleContext, ModuleKind, Result
from certpilot.modules.registry import get_registry


def make_router(prefix: str, kind: ModuleKind) -> APIRouter:
    router = APIRouter(prefix=prefix, dependencies=[Depends(current_session)])

    def load(db: Session, instance_id: int) -> tuple[ModuleInstance, type[BaseModule]]:
        inst = instances.get_instance(db, kind, instance_id)
        if inst is None:
            raise not_found()
        cls = instances.module_class(inst)
        if cls is None:
            raise HTTPException(409, f"Das Modul „{inst.module_id}“ für „{inst.name}“ ist nicht vorhanden "
                                     "(entfernt oder fehlerhaft, siehe Seite „Module“).")
        return inst, cls

    def detail(db: Session, inst: ModuleInstance, cls: type[BaseModule]) -> dict:
        data = serialize.instance_summary(inst, cls)
        data["module"] = serialize.module_info(cls)
        data["fields"] = describe(cls.Config, serialize.visible_values(cls.Config, inst.config),
                                  serialize.stored_secrets(cls.Config, inst.config))
        data["ssh_key"] = ssh_keys.public_info(db, instances.get_box()) if cls.uses_ssh else None
        data["assignments"] = ([serialize.assignment_summary(a) for a in assignments.for_target(db, inst.id)]
                               if kind == ModuleKind.TARGET else None)
        return data

    @router.post("/setup-script")
    def setup_script_preview(body: dict, db: Session = Depends(get_db)):
        """Einrichtungsskript für noch nicht gespeicherte Werte (Vorschau beim Bearbeiten und Anlegen).

        Body: {module_id, values, instance_id?}. Mit instance_id fließen die Zuweisungen
        dieses Ziels ein (eigene sudo-Befehle, Ordner, Gruppen).
        """
        cls = get_registry().get(kind, str(body.get("module_id", "")))
        if cls is None or not cls.uses_ssh:
            return {"script": None, "problems": []}
        try:
            config = cls.Config.model_validate(parse_values(cls.Config, body.get("values")))
        except ValidationError as exc:
            return {"script": None, "problems": [f"{name}: {text}" for name, text
                                                 in instances.validation_messages(exc).items()]}
        module = cls(config, ModuleContext(instance_name="Vorschau", work_dir=Path("/nonexistent")))
        box = instances.get_box()
        configs = []
        if body.get("instance_id") is not None:
            inst = instances.get_instance(db, kind, int(body["instance_id"]))
            if inst is not None and inst.module_id == cls.id:
                configs = [instances.decrypt_secrets(cls.Assignment, a.config, box)
                           for a in assignments.for_target(db, inst.id)]
        script = module.setup_script(ssh_keys.public_info(db, box)["line"], configs)
        db.commit()  # beim allerersten Mal wird der SSH-Schlüssel erzeugt
        return {"script": script, "problems": module.validate_config()}

    def validated(cls: type[BaseModule], data: dict, session: LoginSession, stored: dict | None = None):
        try:
            config = cls.Config.model_validate(data)
        except ValidationError as exc:
            raise FieldErrors.from_validation(exc) from None
        if not session.user.is_admin and (errors := admin_only_changes(cls.Config, config, stored)):
            raise FieldErrors(errors, "Eigene Befehle dürfen nur Administratoren setzen oder ändern.")
        return config

    @router.get("")
    def list_instances(db: Session = Depends(get_db)):
        rows = []
        for inst in instances.list_instances(db, kind):
            row = serialize.instance_summary(inst, instances.module_class(inst))
            if kind == ModuleKind.TARGET:
                row["assignment_count"] = len(assignments.for_target(db, inst.id))
            rows.append(row)
        return rows

    @router.post("", status_code=201)
    def create(body: dict, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
        cls = get_registry().get(kind, str(body.get("module_id", "")))
        if cls is None:
            raise bad_request("Unbekanntes Modul.")
        config = validated(cls, parse_values(cls.Config, body.get("values")), session)
        try:
            inst = instances.save_instance(db, kind=kind, module_cls=cls, name=str(body.get("name", "")),
                                           config=config, username=username(session))
            db.commit()
        except instances.InstanceError as exc:
            db.rollback()
            raise bad_request(str(exc)) from None
        return detail(db, inst, cls)

    @router.get("/{instance_id}")
    def get_one(instance_id: int, db: Session = Depends(get_db)):
        inst, cls = load(db, instance_id)
        return detail(db, inst, cls)

    @router.put("/{instance_id}")
    def update(instance_id: int, body: dict, session: LoginSession = Depends(current_session),
               db: Session = Depends(get_db)):
        inst, cls = load(db, instance_id)
        box = instances.get_box()
        data = instances.merge_secrets(cls.Config, parse_values(cls.Config, body.get("values")), inst.config, box)
        config = validated(cls, data, session, inst.config)
        try:
            instances.save_instance(db, kind=kind, module_cls=cls, name=str(body.get("name", "")), config=config,
                                    username=username(session), instance=inst, box=box)
            db.commit()
        except instances.InstanceError as exc:
            db.rollback()
            raise bad_request(str(exc)) from None
        return detail(db, inst, cls)

    @router.post("/{instance_id}/test")
    def test(instance_id: int, session: LoginSession = Depends(current_session), db: Session = Depends(get_db)):
        inst, _cls = load(db, instance_id)
        try:
            result = instances.build_module(inst, db=db).test_connection()
        except Exception as exc:  # Modulfehler sollen die Anfrage nicht abstürzen lassen
            result = Result(False, f"Fehler im Modul: {exc.__class__.__name__}: {exc}")
        record_event(db, kind.value, "verbindungstest", result.ok, f"„{inst.name}“: {result.message}",
                     username(session))
        db.commit()
        return {"ok": result.ok, "message": result.message, "details": list(result.details)}

    @router.delete("/{instance_id}")
    def delete(instance_id: int, remove_files: bool = False, session: LoginSession = Depends(current_session),
               db: Session = Depends(get_db)):
        """Löscht die Instanz (ein Ziel mit allen Zuweisungen); remove_files=true: vorher Dateien auf dem Ziel
        entfernen."""
        inst = instances.get_instance(db, kind, instance_id)
        if inst is None:
            raise not_found()
        if any(get_runner().is_active(deploy_key(a.id)) for a in assignments.for_target(db, inst.id)):
            raise bad_request("Bitte warten, bis die laufende Verteilung beendet ist.")
        removed: dict = {}
        try:
            if remove_files:
                removed = assignments.cleanup_all(db, assignments.for_target(db, inst.id))
            instances.delete_instance(db, inst, username(session), removed=removed)
        except assignments.CleanupError as exc:
            raise bad_request(f"{exc} Es wurde nichts gelöscht.") from None
        except instances.InstanceError as exc:
            raise bad_request(str(exc)) from None
        db.commit()
        instances.remove_work_dir(kind, instance_id)
        return removal_report(removed)

    return router


dns_router = make_router("/api/dns", ModuleKind.DNS)
target_router = make_router("/api/targets", ModuleKind.TARGET)
