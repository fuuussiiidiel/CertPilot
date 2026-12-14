import pytest
from pydantic import ValidationError

from certpilot.core import instances
from certpilot.core.crypto import SecretBox
from certpilot.modules.base import ModuleKind
from certpilot.modules.registry import get_registry

BOX = SecretBox("t" * 64)


@pytest.fixture
def ovh():
    return get_registry().get(ModuleKind.DNS, "ovh")


def _config(ovh, **overrides):
    values = {"application_key": "ak", "application_secret": "as-geheim", "consumer_key": "ck-geheim"}
    values.update(overrides)
    return ovh.Config.model_validate(values)


def test_geheimnisse_werden_verschluesselt_gespeichert(db, ovh):
    inst = instances.save_instance(db, kind=ModuleKind.DNS, module_cls=ovh, name="OVH", config=_config(ovh),
                                   username="admin", box=BOX)
    db.commit()
    assert inst.config["application_key"] == "ak"  # nicht geheim
    assert inst.config["application_secret"].startswith("v1:")
    assert "as-geheim" not in str(inst.config)
    loaded = instances.decrypt_secrets(ovh.Config, inst.config, BOX)
    assert loaded.application_secret == "as-geheim"


def test_doppelter_name(db, ovh):
    instances.save_instance(db, kind=ModuleKind.DNS, module_cls=ovh, name="OVH", config=_config(ovh),
                            username="admin", box=BOX)
    db.commit()
    with pytest.raises(instances.InstanceError, match="bereits"):
        instances.save_instance(db, kind=ModuleKind.DNS, module_cls=ovh, name="OVH", config=_config(ovh),
                                username="admin", box=BOX)


def test_leer_gelassene_geheimnisse_bleiben_erhalten(db, ovh):
    inst = instances.save_instance(db, kind=ModuleKind.DNS, module_cls=ovh, name="OVH", config=_config(ovh),
                                   username="admin", box=BOX)
    merged = instances.merge_secrets(ovh.Config, {"application_key": "neu", "application_secret": ""},
                                     inst.config, BOX)
    assert merged["application_secret"] == "as-geheim"
    assert merged["application_key"] == "neu"


def test_modulregeln_werden_geprueft(db):
    export = get_registry().get(ModuleKind.TARGET, "lokaler_export")
    with pytest.raises(instances.InstanceError, match="Ordner"):
        instances.save_instance(db, kind=ModuleKind.TARGET, module_cls=export, name="X",
                                config=export.Config(folder="../boese"), username="admin", box=BOX)


def test_deutsche_fehlermeldungen(ovh):
    with pytest.raises(ValidationError) as exc:
        ovh.Config.model_validate({"application_key": "", "endpoint": "mars"})
    messages = instances.validation_messages(exc.value)
    assert messages["application_key"] == "Darf nicht leer sein"
    assert messages["endpoint"] == "Ungültige Auswahl"
    assert messages["application_secret"] == "Pflichtfeld"
