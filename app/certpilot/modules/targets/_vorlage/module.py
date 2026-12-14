"""VORLAGE für ein neues Zielmodul.

So geht's (ausführlich in docs/neues-modul.md):
 1. Diesen Ordner kopieren, z. B. nach modules/targets/proxmox/
    (Ordnername = technischer Name; Kleinbuchstaben, Ziffern, Unterstrich).
 2. In __init__.py den Importpfad auf den neuen Ordner ändern.
 3. Hier Config (Verbindung zur Ziel-Instanz) und Assignment (was mit dem
    Zertifikat passiert) beschreiben und die Methoden implementieren.
 4. Tests in test_module.py in diesem Ordner, Doku-Seite docs/module/<name>.md.
 5. Container neu bauen – das Modul erscheint automatisch in der Oberfläche.

Begriffe:
 - Ziel-Instanz: ein konkretes System, z. B. "Proxmox Knoten 1". Felder: Config.
 - Zuweisung: Zertifikat X geht an diese Instanz, mit diesen Einstellungen.
   Felder: Assignment. Eine Instanz kann mehrere Zuweisungen haben.

Grundregeln:
 - Nur die minimal nötigen Rechte auf dem Zielsystem verlangen und in der
   Doku-Seite genau beschreiben.
 - test_connection() und deploy(dry_run=True) verändern NICHTS.
 - deploy() sichert vorher den alten Stand und gibt ihn als "backup" zurück,
   damit rollback() ihn wiederherstellen kann.
 - Geheimnisse (secret=True) nie in Meldungen oder details schreiben.
"""

from typing import Literal

from certpilot.core.bundle import CertificateBundle
from certpilot.modules.base import DeployResult, Result, TargetModule
from certpilot.modules.fields import ModuleConfig, field


class Config(ModuleConfig):
    host: str = field("Hostname oder IP", "Adresse des Zielsystems.", placeholder="server.example.org")
    port: int = field("Port", default=22, ge=1, le=65535)
    username: str = field("Benutzer", "Benutzer mit minimalen Rechten, siehe Doku-Seite.")
    password: str = field("Passwort", secret=True)


class Assignment(ModuleConfig):
    target_path: str = field("Zielpfad", "Wohin das Zertifikat geschrieben wird.", placeholder="/etc/ssl/certpilot")
    reload: Literal["keiner", "neu_laden"] = field(
        "Dienst danach",
        default="neu_laden",
        choices={"keiner": "nichts tun", "neu_laden": "Dienst neu laden"},
    )


class Module(TargetModule):
    name = "Vorlage Zielsystem"
    description = "Beispiel für ein Zielmodul. Nicht verwenden, sondern kopieren."
    version = "1.0"
    docs = "neues-modul.md"
    Config = Config
    Assignment = Assignment
    supports_dry_run = True
    supports_rollback = True

    def validate_config(self) -> list[str]:
        # Zusätzliche Prüfungen; Feldtypen und Pflichtfelder prüft der Kern schon.
        return []

    def test_connection(self) -> Result:
        # Verbinden, anmelden, Rechte prüfen – ohne etwas zu verändern.
        return Result(False, "Vorlage: kein Verbindungstest implementiert.")

    def deploy(self, bundle: CertificateBundle, assignment: Assignment, dry_run: bool = False) -> DeployResult:
        # 1. Benötigte Dateien erzeugen, z. B.:
        #       from certpilot.core import formats
        #       files = formats.render("pem_fullchain", bundle)
        # 2. dry_run: nur prüfen, ob alles möglich wäre, und zurückgeben.
        # 3. Alten Stand sichern (backup), neue Dateien übertragen, Dienst neu laden.
        # 4. DeployResult(True, "…", [Schritte], backup={…}) zurückgeben.
        return DeployResult(False, "Vorlage: deploy() nicht implementiert.")

    def verify(self, bundle: CertificateBundle, assignment: Assignment) -> Result:
        # Prüfen, ob das Ziel jetzt das neue Zertifikat ausliefert
        # (z. B. TLS-Verbindung aufbauen und bundle.fingerprint_sha256 vergleichen).
        return Result(False, "Vorlage: verify() nicht implementiert.")

    def rollback(self, backup: dict, assignment: Assignment) -> Result:
        # Den in deploy() gesicherten Stand zurückspielen.
        return Result(False, "Vorlage: rollback() nicht implementiert.")
