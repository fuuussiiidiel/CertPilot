"""VORLAGE für ein neues DNS-Modul.

So geht's (ausführlich in docs/neues-modul.md):
 1. Diesen Ordner kopieren, z. B. nach modules/dns/hetzner/
    (Ordnername = technischer Name; Kleinbuchstaben, Ziffern, Unterstrich).
 2. In __init__.py den Importpfad auf den neuen Ordner ändern.
 3. Hier: lego_provider, Felder und lego_environment() anpassen. Den Namen
    des Anbieters und die Variablen nennt die lego-Doku:
    https://go-acme.github.io/lego/dns/
 4. Optional test_connection() implementieren (nur lesende API-Abfrage!).
 5. Tests in test_module.py in diesem Ordner, Doku-Seite docs/dns/<name>.md anlegen.
 6. Container neu bauen – das Modul erscheint automatisch in der Oberfläche.

Ordner, deren Name mit "_" beginnt, werden nicht geladen. Diese Vorlage ist
deshalb in der Oberfläche unsichtbar.
"""

from certpilot.modules.base import DnsModule, Result
from certpilot.modules.fields import ModuleConfig, field


class Config(ModuleConfig):
    # Jedes Feld: Typ, Beschriftung, Hilfetext. secret=True für alles Geheime.
    api_token: str = field(
        "API-Token",
        "Wo man das Token erzeugt und welche Rechte es braucht, steht in der Doku-Seite.",
        secret=True,
        min_length=1,
    )


class Module(DnsModule):
    name = "Vorlage DNS-Anbieter"
    description = "Beispiel für ein DNS-Modul. Nicht verwenden, sondern kopieren."
    version = "1.0"
    docs = "neues-modul.md"
    lego_provider = "beispiel"  # Name laut lego-Doku, z. B. "hetzner"
    Config = Config

    def lego_environment(self) -> dict[str, str]:
        # Variablennamen laut lego-Doku des Anbieters.
        return {"BEISPIEL_API_TOKEN": self.config.api_token}

    def test_connection(self) -> Result:
        # Hier eine harmlose, nur lesende Abfrage an die API des Anbieters stellen,
        # z. B. "Liste der Zonen", und das Ergebnis zurückgeben:
        #   return Result(True, "Verbindung erfolgreich", ["zone1.example", ...])
        return Result(False, "Vorlage: kein Verbindungstest implementiert.")
