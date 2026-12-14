"""Bremse für Anmeldeversuche (gegen Passwortraten und Überlast).

Zwei Grenzen, beide nur im Speicher dieses Prozesses:

- je Absender-Adresse höchstens ATTEMPTS_PER_WINDOW Versuche in WINDOW_SECONDS;
- höchstens MAX_CONCURRENT Passwortprüfungen gleichzeitig. Argon2 braucht
  absichtlich viel Speicher und Rechenzeit; ohne Grenze könnten viele
  gleichzeitige Anmeldungen den Dienst lahmlegen.

Die Sperre einzelner Konten nach Fehlversuchen (core/auth.py) bleibt davon
unberührt. Die Adresse kommt aus der Verbindung: CertPilot liefert TLS selbst
aus. Weiterleitungs-Header wertet Uvicorn nur von 127.0.0.1 aus (Standard von
forwarded_allow_ips), von außen lassen sie sich also nicht fälschen.
"""

import threading
import time
from collections import deque
from contextlib import contextmanager

ATTEMPTS_PER_WINDOW = 10
WINDOW_SECONDS = 60.0
MAX_CONCURRENT = 4
WAIT_FOR_SLOT = 5.0  # Sekunden, die eine Anmeldung auf einen freien Platz wartet
MAX_TRACKED = 10_000  # Adressen im Speicher; darüber werden die ältesten vergessen

_lock = threading.Lock()
_attempts: dict[str, deque[float]] = {}
_slots = threading.BoundedSemaphore(MAX_CONCURRENT)


class TooManyAttempts(Exception):
    def __init__(self, message: str, retry_after: int):
        super().__init__(message)
        self.retry_after = retry_after


def count_attempt(address: str, now: float | None = None) -> None:
    """Zählt einen Versuch; wirft TooManyAttempts, wenn die Adresse ihr Kontingent verbraucht hat."""
    now = time.monotonic() if now is None else now
    with _lock:
        times = _attempts.pop(address, None) or deque()
        while times and times[0] <= now - WINDOW_SECONDS:
            times.popleft()
        _attempts[address] = times  # wieder ans Ende: zuletzt benutzt
        if len(times) >= ATTEMPTS_PER_WINDOW:
            retry = max(1, int(times[0] + WINDOW_SECONDS - now) + 1)
            raise TooManyAttempts("Zu viele Anmeldeversuche. Bitte in einer Minute erneut versuchen.", retry)
        times.append(now)
        while len(_attempts) > MAX_TRACKED:
            del _attempts[next(iter(_attempts))]


@contextmanager
def password_slot():
    """Begrenzt gleichzeitige Passwortprüfungen; wirft TooManyAttempts, wenn kein Platz frei wird."""
    if not _slots.acquire(timeout=WAIT_FOR_SLOT):
        raise TooManyAttempts("Der Dienst ist gerade ausgelastet. Bitte gleich erneut versuchen.", 5)
    try:
        yield
    finally:
        _slots.release()


def reset() -> None:
    """Für Tests: alle gezählten Versuche vergessen."""
    with _lock:
        _attempts.clear()
