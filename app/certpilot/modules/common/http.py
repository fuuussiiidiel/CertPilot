"""Einfache HTTP-Aufrufe für Module (nur Standardbibliothek).

Bewusst klein gehalten: JSON hin, JSON zurück, mit Zeitlimit und
verständlichen Fehlermeldungen.
"""

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_TIMEOUT = 20


@dataclass
class HttpResponse:
    status: int
    data: object  # aus JSON gelesen; bei Nicht-JSON der Text
    text: str


class HttpError(Exception):
    """Netzwerkfehler (keine Verbindung, Zeitüberschreitung …)."""


def request(method: str, url: str, headers: dict | None = None, body: object = None,
            timeout: int = DEFAULT_TIMEOUT) -> HttpResponse:
    """Führt eine Anfrage aus. HTTP-Fehlerstatus (4xx/5xx) sind KEINE Ausnahme,
    sondern stehen in response.status – das Modul entscheidet, was das bedeutet."""
    data = None
    headers = dict(headers or {})
    headers.setdefault("Accept", "application/json")
    if body is not None:
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        headers.setdefault("Content-Type", "application/json")
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        raise HttpError(f"Keine Verbindung zu {url}: {reason}") from exc
    text = raw.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(text) if text else None
    except ValueError:
        parsed = text
    return HttpResponse(status, parsed, text)
