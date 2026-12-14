"""DNS-Modul für OVHcloud (Anmeldung mit Application Key, Secret und Consumer Key).

Doku: docs/dns/ovh.md
API:  https://eu.api.ovh.com/
"""

import hashlib
import time
from typing import Literal

from certpilot.modules.base import DnsModule, Result
from certpilot.modules.common import http
from certpilot.modules.fields import ModuleConfig, field

# lego-Endpunktname -> Basis-URL der API
ENDPOINTS = {
    "ovh-eu": "https://eu.api.ovh.com/1.0",
    "ovh-ca": "https://ca.api.ovh.com/1.0",
    "ovh-us": "https://api.us.ovhcloud.com/1.0",
}


class Config(ModuleConfig):
    endpoint: Literal["ovh-eu", "ovh-ca", "ovh-us"] = field(
        "API-Endpunkt",
        "Region des OVH-Kontos. Für Kunden in Europa: OVH Europa.",
        default="ovh-eu",
        choices={"ovh-eu": "OVH Europa (ovh-eu)", "ovh-ca": "OVH Kanada (ovh-ca)", "ovh-us": "OVH USA (ovh-us)"},
    )
    application_key: str = field("Application Key", min_length=1)
    application_secret: str = field("Application Secret", secret=True, min_length=1)
    consumer_key: str = field(
        "Consumer Key",
        "Legt die Rechte fest. Nötig sind nur POST und DELETE auf /domain/zone/*.",
        secret=True,
        min_length=1,
    )


def signature(secret: str, consumer_key: str, method: str, url: str, body: str, timestamp: int) -> str:
    """Signatur nach OVH-Verfahren: "$1$" + SHA1(AS+CK+METHODE+URL+BODY+ZEIT, mit "+" verbunden)."""
    raw = "+".join([secret, consumer_key, method.upper(), url, body, str(timestamp)])
    return "$1$" + hashlib.sha1(raw.encode()).hexdigest()


class Module(DnsModule):
    name = "OVHcloud"
    description = "DNS bei OVHcloud. Benötigt Application Key, Application Secret und Consumer Key."
    version = "1.0"
    docs = "dns/ovh.md"
    lego_provider = "ovh"
    Config = Config

    def lego_environment(self) -> dict[str, str]:
        return {
            "OVH_ENDPOINT": self.config.endpoint,
            "OVH_APPLICATION_KEY": self.config.application_key,
            "OVH_APPLICATION_SECRET": self.config.application_secret,
            "OVH_CONSUMER_KEY": self.config.consumer_key,
        }

    def _server_time(self, base: str) -> int:
        """Uhrzeit des OVH-Servers (gegen falsch gehende Uhren); sonst die eigene."""
        try:
            response = http.request("GET", f"{base}/auth/time")
            if response.status == 200 and isinstance(response.data, int):
                return response.data
        except http.HttpError:
            pass
        return int(time.time())

    def test_connection(self) -> Result:
        """Fragt die eigenen Zugangsdaten ab (/auth/currentCredential, verändert nichts)."""
        base = ENDPOINTS[self.config.endpoint]
        url = f"{base}/auth/currentCredential"
        ts = self._server_time(base)
        headers = {
            "X-Ovh-Application": self.config.application_key,
            "X-Ovh-Consumer": self.config.consumer_key,
            "X-Ovh-Timestamp": str(ts),
            "X-Ovh-Signature": signature(
                self.config.application_secret, self.config.consumer_key, "GET", url, "", ts
            ),
        }
        try:
            response = http.request("GET", url, headers=headers)
        except http.HttpError as exc:
            return Result(False, str(exc))

        data = response.data if isinstance(response.data, dict) else {}
        if response.status == 200:
            rules = [f"{r.get('method')} {r.get('path')}" for r in data.get("rules", [])]
            status = data.get("status", "?")
            if status != "validated":
                return Result(False, f"Consumer Key ist nicht freigeschaltet (Status: {status}).", rules)
            return Result(True, "Verbindung erfolgreich, Zugangsdaten gültig. Erteilte Rechte:", rules)
        if data.get("errorCode") == "NOT_GRANTED_CALL":
            # Anmeldung hat funktioniert, nur diese Abfrage ist (bei minimalen Rechten) nicht erlaubt.
            return Result(True, "Zugangsdaten gültig (die Rechte selbst können mit minimalen Rechten nicht abgefragt werden).")
        message = data.get("message") or response.text[:200]
        return Result(False, f"OVH lehnt die Zugangsdaten ab (HTTP {response.status}): {message}")
