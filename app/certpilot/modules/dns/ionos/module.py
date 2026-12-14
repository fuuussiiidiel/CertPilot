"""DNS-Modul für IONOS (DNS-API von IONOS Hosting).

Doku: docs/dns/ionos.md
API:  https://developer.hosting.ionos.com/docs/dns
"""

from certpilot.modules.base import DnsModule, Result
from certpilot.modules.common import http
from certpilot.modules.fields import ModuleConfig, field

API_URL = "https://api.hosting.ionos.com/dns/v1"


class Config(ModuleConfig):
    api_prefix: str = field(
        "API-Schlüssel: Präfix (öffentlich)",
        "Der öffentliche Teil des API-Schlüssels aus dem IONOS-Developer-Portal.",
        min_length=1,
    )
    api_secret: str = field(
        "API-Schlüssel: Geheimer Teil",
        "Wird nur einmal bei der Erstellung angezeigt.",
        secret=True,
        min_length=1,
    )


class Module(DnsModule):
    name = "IONOS"
    description = "DNS bei IONOS. Benötigt einen API-Schlüssel für die DNS-API."
    version = "1.0"
    docs = "dns/ionos.md"
    lego_provider = "ionos"
    Config = Config

    def _api_key(self) -> str:
        # lego und die IONOS-API erwarten den Schlüssel als "<Präfix>.<Geheimnis>".
        return f"{self.config.api_prefix}.{self.config.api_secret}"

    def lego_environment(self) -> dict[str, str]:
        return {"IONOS_API_KEY": self._api_key()}

    def test_connection(self) -> Result:
        """Fragt die Liste der DNS-Zonen ab (nur lesend)."""
        try:
            response = http.request("GET", f"{API_URL}/zones", headers={"X-API-Key": self._api_key()})
        except http.HttpError as exc:
            return Result(False, str(exc))
        if response.status == 401:
            return Result(False, "IONOS lehnt den API-Schlüssel ab (Präfix oder geheimer Teil falsch).")
        if response.status != 200 or not isinstance(response.data, list):
            return Result(False, f"Unerwartete Antwort von IONOS (HTTP {response.status}): {response.text[:200]}")
        zones = sorted(z.get("name", "?") for z in response.data)
        return Result(True, f"Verbindung erfolgreich, {len(zones)} DNS-Zone(n) gefunden.", zones)
