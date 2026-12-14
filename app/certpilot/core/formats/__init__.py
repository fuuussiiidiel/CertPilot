"""Formatbibliothek: wandelt ein CertificateBundle in Dateien für ein Ziel um.

Jedes Format ist ein Format-Objekt und wird mit register() angemeldet. Alle
Python-Dateien in diesem Ordner werden beim ersten Zugriff automatisch
geladen. Ein neues Format ist also: neue Datei anlegen, Funktion schreiben,
register() aufrufen – fertig.
"""

import importlib
import pkgutil
from collections.abc import Callable
from dataclasses import dataclass, field

from certpilot.core.bundle import CertificateBundle

# Funktion: (Bundle, Optionen) -> {Dateiname: Inhalt}
RenderFunction = Callable[[CertificateBundle, dict], dict[str, bytes]]
# Funktion: (erwartet, vorgefunden, Optionen) -> gleicher Inhalt?
SameFunction = Callable[[bytes, bytes, dict], bool]


@dataclass(frozen=True)
class Format:
    id: str  # technischer Name, z. B. "pem_fullchain"
    name: str  # Anzeigename, z. B. "PEM: Zertifikat mit Kette"
    description: str
    render: RenderFunction
    # Optionen, die das Format versteht, z. B. {"password": "Passwort für die PFX-Datei"}
    options: dict[str, str] = field(default_factory=dict)
    # Vergleich zweier Dateien dieses Formats. Ohne: Byte für Byte. Nötig, wenn das Format
    # bei jedem Erzeugen andere Bytes liefert (z. B. PKCS#12 mit zufälligem Salz).
    same: SameFunction | None = None


_FORMATS: dict[str, Format] = {}
_loaded = False


def register(fmt: Format) -> None:
    if fmt.id in _FORMATS:
        raise ValueError(f"Format {fmt.id!r} ist doppelt registriert")
    _FORMATS[fmt.id] = fmt


def _load_all() -> None:
    global _loaded
    if _loaded:
        return
    _loaded = True
    for info in pkgutil.iter_modules(__path__):
        importlib.import_module(f"{__name__}.{info.name}")


def all_formats() -> list[Format]:
    _load_all()
    return sorted(_FORMATS.values(), key=lambda f: f.name)


def get_format(format_id: str) -> Format:
    _load_all()
    try:
        return _FORMATS[format_id]
    except KeyError:
        raise KeyError(f"Unbekanntes Format: {format_id}") from None


def render(format_id: str, bundle: CertificateBundle, options: dict | None = None) -> dict[str, bytes]:
    """Erzeugt die Dateien eines Formats."""
    return get_format(format_id).render(bundle, options or {})


def same_content(format_id: str, expected: bytes, actual: bytes, options: dict) -> bool:
    """Enthalten zwei Dateien dieses Formats dasselbe? (Inhalt, nicht unbedingt dieselben Bytes)"""
    if expected == actual:
        return True
    fmt = get_format(format_id)
    if fmt.same is None:
        return False
    try:
        return fmt.same(expected, actual, options)
    except (ValueError, TypeError):
        return False  # beschädigt oder falsches Passwort
