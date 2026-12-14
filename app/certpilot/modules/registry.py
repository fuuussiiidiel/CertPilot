"""Findet Module automatisch.

Durchsucht die Ordner modules/dns/ und modules/targets/. Jeder Unterordner,
dessen Name nicht mit "_" beginnt, ist ein Modul. Er muss in seiner
__init__.py eine Klasse namens Module bereitstellen.

Ein fehlerhaftes Modul bringt CertPilot nicht zum Absturz: Der Fehler wird
gesammelt und auf der Seite "Module" angezeigt.
"""

import importlib
import pkgutil
import traceback
from dataclasses import dataclass
from functools import lru_cache

from certpilot.modules.base import BaseModule, DnsModule, ModuleKind, TargetModule

# Art -> (Python-Paket, erwartete Basisklasse)
KIND_PACKAGES: dict[ModuleKind, tuple[str, type[BaseModule]]] = {
    ModuleKind.DNS: ("certpilot.modules.dns", DnsModule),
    ModuleKind.TARGET: ("certpilot.modules.targets", TargetModule),
}


@dataclass(frozen=True)
class LoadError:
    kind: ModuleKind
    folder: str
    message: str


@dataclass(frozen=True)
class Registry:
    modules: dict[ModuleKind, dict[str, type[BaseModule]]]
    errors: list[LoadError]

    def of_kind(self, kind: ModuleKind) -> list[type[BaseModule]]:
        return sorted(self.modules[kind].values(), key=lambda m: m.name.lower())

    def get(self, kind: ModuleKind, module_id: str) -> type[BaseModule] | None:
        return self.modules[kind].get(module_id)


def _check_module_class(cls, base: type[BaseModule]) -> str | None:
    """Gibt eine Fehlermeldung zurück, wenn die Klasse nicht passt."""
    if not isinstance(cls, type) or not issubclass(cls, base):
        return f"'Module' muss von {base.__name__} erben"
    for attr in ("name", "description"):
        if not getattr(cls, attr, None):
            return f"Klassenattribut '{attr}' fehlt"
    if base is DnsModule and not getattr(cls, "lego_provider", None):
        return "Klassenattribut 'lego_provider' fehlt"
    return None


def discover(include_templates: bool = False) -> Registry:
    modules: dict[ModuleKind, dict[str, type[BaseModule]]] = {k: {} for k in KIND_PACKAGES}
    errors: list[LoadError] = []
    for kind, (package_name, base) in KIND_PACKAGES.items():
        package = importlib.import_module(package_name)
        for info in sorted(pkgutil.iter_modules(package.__path__), key=lambda i: i.name):
            if not info.ispkg or (info.name.startswith("_") and not include_templates):
                continue
            try:
                mod = importlib.import_module(f"{package_name}.{info.name}")
                cls = getattr(mod, "Module", None)
                if cls is None:
                    raise ImportError("Keine Klasse 'Module' in __init__.py gefunden")
                problem = _check_module_class(cls, base)
                if problem:
                    raise TypeError(problem)
            except Exception as exc:
                last = traceback.extract_tb(exc.__traceback__)[-1] if exc.__traceback__ else None
                where = f" ({last.filename.rsplit('/', 1)[-1]}:{last.lineno})" if last else ""
                errors.append(LoadError(kind, info.name, f"{exc.__class__.__name__}: {exc}{where}"))
                continue
            cls.id = info.name
            modules[kind][info.name] = cls
    return Registry(modules, errors)


@lru_cache
def get_registry() -> Registry:
    """Die Module der laufenden Anwendung (einmal beim ersten Zugriff gesucht)."""
    return discover()
