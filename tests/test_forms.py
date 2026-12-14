from certpilot.api.fields import build_fields, parse_values
from certpilot.modules.dns.ovh.module import Config as OvhConfig
from certpilot.modules.targets.lokaler_export.module import Assignment


def test_felder_aus_modell():
    fields = {f.name: f for f in build_fields(OvhConfig)}
    assert fields["endpoint"].input == "select"
    assert {"value": "ovh-eu", "label": "OVH Europa (ovh-eu)"} in fields["endpoint"].options
    assert fields["endpoint"].value == "ovh-eu"  # Standardwert
    assert fields["application_secret"].input == "password"
    assert fields["application_secret"].secret
    assert fields["application_key"].required


def test_geheimnisse_werden_nie_vorbelegt():
    fields = {f.name: f for f in build_fields(OvhConfig, values={"application_secret": "xyz"},
                                              stored_secrets={"application_secret"})}
    f = fields["application_secret"]
    assert f.value == ""
    assert not f.required  # leer lassen = behalten
    assert "gespeichert" in f.placeholder


def test_format_auswahl_und_checkbox():
    fields = {f.name: f for f in build_fields(Assignment)}
    assert fields["format"].input == "select"
    assert any(o["value"] == "pkcs12" for o in fields["format"].options)
    assert fields["pfx_legacy"].input == "checkbox"


def test_werte_einlesen():
    data = parse_values(Assignment, {"format": " pkcs12 ", "pfx_legacy": True, "pfx_password": " geheim ",
                                     "unbekannt": "x"})
    assert data["format"] == "pkcs12" and data["pfx_legacy"] is True
    assert data["pfx_password"] == " geheim "  # Geheimnisse werden nicht verändert
    assert "unbekannt" not in data
    assert parse_values(Assignment, {"pfx_legacy": False})["pfx_legacy"] is False
    assert "endpoint" not in parse_values(OvhConfig, {"endpoint": ""})  # leer = Standardwert
    assert "pfx_legacy" not in parse_values(Assignment, None)  # fehlt: Standardwert gilt
