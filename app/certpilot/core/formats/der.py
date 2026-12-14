"""DER: binäre Form eines einzelnen Zertifikats (ohne Schlüssel)."""

from cryptography.hazmat.primitives import serialization

from certpilot.core.formats import Format, register

register(Format(
    id="der",
    name="DER: nur Zertifikat, binär",
    description="Eine Datei cert.der ohne Schlüssel und Kette (z. B. für Geräte, die nur DER verstehen).",
    render=lambda b, o: {"cert.der": b.certificate().public_bytes(serialization.Encoding.DER)},
))
