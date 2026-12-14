import pytest

from certpilot.core.crypto import DecryptionError, SecretBox


def test_verschluesseln_und_entschluesseln():
    box = SecretBox("a" * 64)
    stored = box.encrypt("geheimes Passwort äöü")
    assert stored.startswith("v1:")
    assert "geheim" not in stored
    assert box.decrypt(stored) == "geheimes Passwort äöü"


def test_gleicher_klartext_ergibt_unterschiedliche_werte():
    box = SecretBox("a" * 64)
    assert box.encrypt("x") != box.encrypt("x")


def test_falscher_hauptschluessel_schlaegt_fehl():
    stored = SecretBox("a" * 64).encrypt("x")
    with pytest.raises(DecryptionError):
        SecretBox("b" * 64).decrypt(stored)


def test_veraenderter_wert_wird_erkannt():
    box = SecretBox("a" * 64)
    stored = box.encrypt("x")
    tampered = stored[:-4] + ("AAAA" if not stored.endswith("AAAA") else "BBBB")
    with pytest.raises(DecryptionError):
        box.decrypt(tampered)


def test_unbekanntes_format():
    with pytest.raises(DecryptionError):
        SecretBox("a" * 64).decrypt("klartext")


def test_leerer_hauptschluessel_wird_abgelehnt():
    with pytest.raises(ValueError):
        SecretBox("")
