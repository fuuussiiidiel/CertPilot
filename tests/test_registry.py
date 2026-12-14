import sys

from certpilot.modules import registry
from certpilot.modules.base import DnsModule, ModuleKind, TargetModule


def test_eingebaute_module_werden_gefunden():
    reg = registry.discover()
    assert reg.errors == []
    assert {"ionos", "ovh"} <= set(reg.modules[ModuleKind.DNS])
    assert "lokaler_export" in reg.modules[ModuleKind.TARGET]
    assert reg.get(ModuleKind.DNS, "ionos").id == "ionos"


def test_vorlagen_werden_nicht_geladen_aber_sind_fehlerfrei():
    assert "_vorlage" not in registry.discover().modules[ModuleKind.TARGET]
    with_templates = registry.discover(include_templates=True)
    assert with_templates.errors == []
    assert "_vorlage" in with_templates.modules[ModuleKind.TARGET]
    assert "_vorlage" in with_templates.modules[ModuleKind.DNS]


def _make_package(root, name, modules: dict[str, str]):
    pkg = root / name
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    for folder, code in modules.items():
        (pkg / folder).mkdir()
        (pkg / folder / "__init__.py").write_text(code)


def test_neuer_ordner_wird_automatisch_erkannt_und_fehler_gesammelt(tmp_path, monkeypatch):
    good = (
        "from certpilot.modules.base import TargetModule\n"
        "class Module(TargetModule):\n    name = 'Gut'\n    description = 'funktioniert'\n"
    )
    _make_package(tmp_path, "cp_test_ziele", {
        "gut": good,
        "kaputt": "raise RuntimeError('absichtlich kaputt')\n",
        "ohne_klasse": "x = 1\n",
        "falsche_basis": "class Module:\n    name = 'x'\n    description = 'y'\n",
    })
    _make_package(tmp_path, "cp_test_dns", {
        "ohne_lego": (
            "from certpilot.modules.base import DnsModule\n"
            "class Module(DnsModule):\n    name = 'x'\n    description = 'y'\n"
        ),
    })
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setattr(registry, "KIND_PACKAGES", {
        ModuleKind.TARGET: ("cp_test_ziele", TargetModule),
        ModuleKind.DNS: ("cp_test_dns", DnsModule),
    })
    reg = registry.discover()
    assert list(reg.modules[ModuleKind.TARGET]) == ["gut"]
    errors = {e.folder: e.message for e in reg.errors}
    assert "absichtlich kaputt" in errors["kaputt"]
    assert "Keine Klasse 'Module'" in errors["ohne_klasse"]
    assert "erben" in errors["falsche_basis"]
    assert "lego_provider" in errors["ohne_lego"]
    for name in list(sys.modules):
        if name.startswith(("cp_test_ziele", "cp_test_dns")):
            del sys.modules[name]
