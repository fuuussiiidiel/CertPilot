"""Hilfen, mit denen Module ihre Konfigurationsfelder beschreiben.

Ein Modul beschreibt seine Felder als Pydantic-Modell. Aus den Angaben hier
erzeugt die Weboberfläche automatisch das Formular:

    class Config(ModuleConfig):
        host: str = field("Hostname", "DNS-Name oder IP des Servers")
        port: int = field("SSH-Port", default=22)
        password: str = field("Passwort", secret=True)
        mode: Literal["a", "b"] = field("Modus", default="a", choices={"a": "Variante A", "b": "Variante B"})

Feldtypen und ihre Darstellung im Formular:
    str            Textfeld (mit secret=True: Passwortfeld, verschlüsselt gespeichert)
    str + widget="textarea"   mehrzeiliges Textfeld
    int            Zahlenfeld
    bool           Ankreuzfeld
    Literal[...]   Auswahlliste (Beschriftungen über choices)
"""

from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from pydantic_core import PydanticUndefined


class ModuleConfig(BaseModel):
    """Basis für alle Konfigurationsmodelle von Modulen."""

    # Unbekannte Felder sind ein Fehler (Tippfehler fallen sofort auf).
    model_config = ConfigDict(extra="forbid")


def field(
    label: str,
    help: str = "",
    *,
    default: Any = PydanticUndefined,
    secret: bool = False,
    widget: str | None = None,
    placeholder: str | None = None,
    choices: dict[str, str] | None = None,
    admin_only: bool = False,
    **kwargs: Any,
) -> Any:
    """Beschreibt ein Konfigurationsfeld.

    label       Beschriftung im Formular
    help        Hilfetext unter dem Feld
    default     Standardwert; ohne default ist das Feld ein Pflichtfeld
    secret      Geheimnis (Passwort, API-Schlüssel): verschlüsselt gespeichert,
                nie angezeigt, nie protokolliert
    widget      "textarea" für mehrzeilige Eingaben
    placeholder Beispieltext im leeren Feld
    choices     Beschriftungen für Auswahllisten {Wert: Anzeigetext}
    admin_only  nur Administratoren dürfen den Wert setzen oder ändern (z. B. eigene
                Befehle, die auf dem Zielserver laufen)
    kwargs      weitere Pydantic-Prüfungen, z. B. ge=1, le=65535, min_length=1
    """
    extra: dict[str, Any] = {}
    if secret:
        extra["secret"] = True
    if widget:
        extra["widget"] = widget
    if placeholder:
        extra["placeholder"] = placeholder
    if choices:
        extra["choices"] = choices
    if admin_only:
        extra["admin_only"] = True
    return Field(default, title=label, description=help, json_schema_extra=extra or None, **kwargs)


def field_extra(model: type[BaseModel], name: str) -> dict[str, Any]:
    extra = model.model_fields[name].json_schema_extra
    return extra if isinstance(extra, dict) else {}


def secret_field_names(model: type[BaseModel]) -> set[str]:
    """Namen aller Felder, die als Geheimnis markiert sind."""
    return {name for name in model.model_fields if field_extra(model, name).get("secret")}


def admin_only_field_names(model: type[BaseModel]) -> set[str]:
    """Namen aller Felder, die nur Administratoren ändern dürfen."""
    return {name for name in model.model_fields if field_extra(model, name).get("admin_only")}
