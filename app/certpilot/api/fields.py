"""Beschreibt die Felder der Konfigurationsmodelle (Module, Einstellungen) für die
Oberfläche und liest die eingegebenen Werte wieder aus.

Die Oberfläche baut ihre Formulare allein aus dieser Beschreibung. Ein neues
Modul braucht deshalb keinen eigenen Code in der Oberfläche.
"""

import types
import typing
from dataclasses import asdict, dataclass, field
from typing import Any, Literal

from pydantic import BaseModel

from certpilot.core import formats
from certpilot.modules.fields import admin_only_field_names, field_extra


@dataclass
class FormField:
    name: str
    label: str
    help: str
    input: str  # text, password, number, checkbox, select, textarea
    required: bool
    value: Any = None
    secret: bool = False
    has_stored_secret: bool = False  # beim Bearbeiten: es gibt schon einen Wert
    placeholder: str = ""
    admin_only: bool = False  # nur Administratoren dürfen den Wert ändern
    options: list[dict[str, str]] = field(default_factory=list)  # [{"value": …, "label": …}]


def _base_type(annotation):
    """Entfernt Optional[...] und liefert den eigentlichen Typ."""
    origin = typing.get_origin(annotation)
    if origin in (typing.Union, types.UnionType):
        args = [a for a in typing.get_args(annotation) if a is not type(None)]
        if len(args) == 1:
            return args[0]
    return annotation


def build_fields(model: type[BaseModel], values: dict | None = None,
                 stored_secrets: set[str] | None = None) -> list[FormField]:
    values, stored_secrets = values or {}, stored_secrets or set()
    result = []
    for name, info in model.model_fields.items():
        extra = field_extra(model, name)
        typ = _base_type(info.annotation)
        default = None if info.is_required() else info.default
        ff = FormField(
            name=name,
            label=info.title or name,
            help=info.description or "",
            input="text",
            required=info.is_required(),
            value=values.get(name, default),
            secret=bool(extra.get("secret")),
            has_stored_secret=name in stored_secrets,
            placeholder=extra.get("placeholder", ""),
            admin_only=bool(extra.get("admin_only")),
        )
        if ff.secret:
            ff.input = "password"
            ff.value = ""  # Geheimnisse werden nie an die Oberfläche zurückgegeben
            if ff.has_stored_secret:
                ff.required = False
                ff.placeholder = "gespeichert – leer lassen, um ihn zu behalten"
        elif extra.get("widget") == "textarea":
            ff.input = "textarea"
        elif extra.get("widget") == "format":
            ff.input = "select"
            ff.options = [{"value": f.id, "label": f.name} for f in formats.all_formats()]
        elif typing.get_origin(typ) is Literal:
            labels = extra.get("choices", {})
            ff.input = "select"
            ff.options = [{"value": str(v), "label": labels.get(v, str(v))} for v in typing.get_args(typ)]
        elif typ is bool:
            ff.input = "checkbox"
            ff.required = False
        elif typ is int:
            ff.input = "number"
        result.append(ff)
    return result


def describe(model: type[BaseModel], values: dict | None = None,
             stored_secrets: set[str] | None = None) -> list[dict]:
    """Feldbeschreibung als JSON-fähige Liste."""
    return [asdict(f) for f in build_fields(model, values, stored_secrets)]


def parse_values(model: type[BaseModel], data: dict | None) -> dict:
    """Übernimmt die Werte aus der Oberfläche passend zu den Feldtypen (Prüfung macht danach Pydantic).

    Leere optionale Felder fallen weg, damit der Standardwert gilt. Leere Geheimnisse fallen
    ebenfalls weg; beim Bearbeiten bleibt dann der gespeicherte Wert (merge_secrets).
    """
    data = data if isinstance(data, dict) else {}
    result: dict[str, Any] = {}
    for name, info in model.model_fields.items():
        typ = _base_type(info.annotation)
        raw = data.get(name)
        if typ is bool:
            if name in data:  # fehlt der Schlüssel ganz, gilt der Standardwert
                result[name] = raw is True or raw in ("on", "true", "1", 1)
            continue
        if raw is None:
            continue
        if isinstance(raw, str):
            if not field_extra(model, name).get("secret"):
                raw = raw.strip()
            if raw == "" and not info.is_required():
                continue
        result[name] = raw
    return result


ADMIN_ONLY_MESSAGE = "Nur Administratoren dürfen diesen Wert setzen oder ändern."


def admin_only_changes(model: type[BaseModel], config: BaseModel, stored: dict | None) -> dict[str, str]:
    """Felder mit admin_only, deren neuer Wert vom gespeicherten (beim Anlegen: vom Standard) abweicht."""
    errors = {}
    for name in admin_only_field_names(model):
        info = model.model_fields[name]
        before = stored.get(name, info.default) if stored is not None else info.default
        if getattr(config, name) != before:
            errors[name] = ADMIN_ONLY_MESSAGE
    return errors
