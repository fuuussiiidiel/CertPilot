"""DNS-Modul für AutoDNS (InterNetX), z. B. Domains, die unter login.autodns.com verwaltet werden.

Die DNS-Einträge für Let's Encrypt setzt lego über die JSON-API von AutoDNS
(Anbieter „autodns“). CertPilot prüft beim Verbindungstest nur lesend die Zonenliste.

Doku: docs/dns/autodns.md
API:  https://help.internetx.com/display/APIJSONEN
"""

import base64

from certpilot.modules.base import DnsModule, Result
from certpilot.modules.common import http
from certpilot.modules.fields import ModuleConfig, field

API_URL = "https://api.autodns.com/v1"
# AutoDNS übernimmt Änderungen meist in Sekunden, braucht aber gelegentlich ein paar Minuten bis alle
# Nameserver sie ausliefern. lego wartet standardmäßig nur 2 Minuten.
PROPAGATION_TIMEOUT = 600


class Config(ModuleConfig):
    api_user: str = field(
        "API-Benutzer", "Eigener AutoDNS-Benutzer nur für CertPilot, siehe Doku-Seite (nicht der Hauptzugang).",
        min_length=1)
    api_password: str = field("Passwort", "Passwort dieses Benutzers.", secret=True, min_length=1)
    context: int = field(
        "Kontext", "AutoDNS-Kontext. 4 für normale Kundenkonten (Standard). Nur ändern, wenn InterNetX einen "
        "anderen genannt hat.", default=4, ge=1, le=99999)


class Module(DnsModule):
    name = "AutoDNS (InterNetX)"
    description = "DNS bei AutoDNS von InterNetX (login.autodns.com). Benötigt einen API-Benutzer."
    version = "1.0"
    docs = "dns/autodns.md"
    lego_provider = "autodns"
    Config = Config

    def lego_environment(self) -> dict[str, str]:
        return {
            "AUTODNS_API_USER": self.config.api_user,
            "AUTODNS_API_PASSWORD": self.config.api_password,
            "AUTODNS_CONTEXT": str(self.config.context),
            "AUTODNS_PROPAGATION_TIMEOUT": str(PROPAGATION_TIMEOUT),
        }

    def _headers(self) -> dict[str, str]:
        token = base64.b64encode(f"{self.config.api_user}:{self.config.api_password}".encode()).decode()
        return {"Authorization": f"Basic {token}", "X-Domainrobot-Context": str(self.config.context)}

    def test_connection(self) -> Result:
        """Sucht die DNS-Zonen (nur lesend)."""
        try:
            response = http.request("POST", f"{API_URL}/zone/_search", headers=self._headers(),
                                    body={"view": {"limit": 1000}})
        except http.HttpError as exc:
            return Result(False, str(exc))
        data = response.data if isinstance(response.data, dict) else {}
        status = data.get("status") or {}
        if response.status in (401, 403):
            return Result(False, "AutoDNS lehnt die Anmeldung ab (Benutzer, Passwort oder Kontext falsch, oder "
                          f"dem Benutzer fehlt das Recht, Zonen zu lesen). {status.get('text', '')}".strip())
        if response.status != 200 or status.get("type") != "SUCCESS":
            text = status.get("text") or response.text[:200]
            return Result(False, f"Unerwartete Antwort von AutoDNS (HTTP {response.status}): {text}")
        zones = sorted(z.get("origin", "?") for z in data.get("data") or [] if isinstance(z, dict))
        if not zones:
            return Result(False, "Anmeldung erfolgreich, aber der Benutzer sieht keine DNS-Zone. Rechte des "
                          "Benutzers in AutoDNS prüfen.")
        return Result(True, f"Verbindung erfolgreich, {len(zones)} DNS-Zone(n) gefunden.", zones)
