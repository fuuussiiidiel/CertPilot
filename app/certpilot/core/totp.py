"""Einmalcodes nach RFC 6238 (TOTP), wie sie Authenticator-Apps erzeugen.

Wird für die Zwei-Faktor-Anmeldung an CertPilot verwendet und von Modulen,
die sich selbst mit einem Code anmelden müssen (z. B. Synology DSM).
"""

import base64
import hashlib
import hmac
import io
import secrets
import struct
import time
import urllib.parse

PERIOD = 30
DIGITS = 6


class TotpError(ValueError):
    """Ungültiges Geheimnis."""


def random_secret() -> str:
    """Neues Geheimnis (160 Bit, Base32 ohne Auffüllzeichen)."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    cleaned = secret.replace(" ", "").replace("-", "").upper()
    try:
        return base64.b32decode(cleaned + "=" * (-len(cleaned) % 8))
    except ValueError:  # auch binascii.Error
        raise TotpError("Das TOTP-Geheimnis ist kein gültiger Base32-Text.") from None


def code_at_step(secret: str, step: int, digits: int = DIGITS) -> str:
    digest = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(value).zfill(digits)


def totp(secret: str, at: float | None = None, digits: int = DIGITS) -> str:
    """Code für den Zeitpunkt at (Standard: jetzt)."""
    return code_at_step(secret, int((time.time() if at is None else at) // PERIOD), digits)


def matching_step(secret: str, code: str, now: float | None = None) -> int | None:
    """Zeitschritt, zu dem der Code passt (±1 Schritt für ungenaue Uhren), sonst None."""
    code = "".join(ch for ch in code if ch.isdigit())
    if len(code) != DIGITS:
        return None
    step = int((time.time() if now is None else now) // PERIOD)
    for candidate in (step - 1, step, step + 1):
        if hmac.compare_digest(code_at_step(secret, candidate), code):
            return candidate
    return None


def provisioning_uri(secret: str, account: str, issuer: str) -> str:
    """otpauth://-Adresse für den QR-Code."""
    label = urllib.parse.quote(f"{issuer}:{account}")
    query = urllib.parse.urlencode({"secret": secret, "issuer": issuer, "digits": DIGITS, "period": PERIOD})
    return f"otpauth://totp/{label}?{query}"


def qr_svg(text: str) -> str:
    """QR-Code als eigenständiges SVG (lokal erzeugt, kein Online-Dienst)."""
    import segno

    buffer = io.BytesIO()
    segno.make(text, error="m").save(buffer, kind="svg", scale=5, border=2, dark="#111827", light="#ffffff",
                                     xmldecl=False, svgns=True)
    return buffer.getvalue().decode()
