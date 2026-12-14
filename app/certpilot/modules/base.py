"""Basisklassen und gemeinsame Datentypen für alle Module.

Ein Modul erbt von DnsModule oder TargetModule, setzt die Klassenattribute
(name, description, Config …) und implementiert die Methoden. Den Rest –
Formular, Speicherung, Verschlüsselung, Protokoll – übernimmt der Kern.
"""

from collections.abc import Callable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import ClassVar

from certpilot.core.bundle import CertificateBundle
from certpilot.modules.fields import ModuleConfig


class ModuleKind(StrEnum):
    DNS = "dns"
    TARGET = "target"


@dataclass
class Result:
    """Ergebnis einer Aktion, so wie es in Oberfläche und Protokoll erscheint."""

    ok: bool
    message: str
    # Zusätzliche Zeilen, z. B. gefundene DNS-Zonen oder einzelne Schritte.
    details: list[str] = field(default_factory=list)


@dataclass
class DeployResult(Result):
    """Ergebnis einer Verteilung.

    backup: Angaben, die rollback() braucht, um den alten Zustand
            wiederherzustellen (z. B. Pfade der gesicherten Dateien). Wird vom
            Kern gespeichert und unverändert an rollback() übergeben.
    """

    backup: dict = field(default_factory=dict)


@dataclass(frozen=True)
class ModuleContext:
    """Was der Kern einem Modul zur Verfügung stellt."""

    instance_name: str  # Name der Instanz, z. B. "Apache Reverse Proxy"
    work_dir: Path  # eigener Arbeitsordner der Instanz (z. B. für Sicherungen)
    # Liefert den privaten SSH-Schlüssel von CertPilot (PEM, OpenSSH-Format).
    # Wird erst beim Aufruf geladen bzw. beim allerersten Mal erzeugt.
    ssh_private_key: Callable[[], str] | None = None


class BaseModule:
    """Gemeinsame Grundlage aller Module. Nicht direkt verwenden."""

    kind: ClassVar[ModuleKind]
    # Wird von der Registry aus dem Ordnernamen gesetzt.
    id: ClassVar[str] = ""
    name: ClassVar[str]  # Anzeigename
    description: ClassVar[str]  # ein, zwei Sätze für die Oberfläche
    version: ClassVar[str] = "1.0"
    # Verweis auf die Doku-Seite, relativ zu docs/, z. B. "dns/ionos.md"
    docs: ClassVar[str] = ""
    # Konfigurationsfelder einer Instanz (Verbindungsdaten, Zugangsdaten).
    Config: ClassVar[type[ModuleConfig]] = ModuleConfig
    # True: Modul meldet sich per SSH mit dem Schlüssel von CertPilot an. Die
    # Oberfläche zeigt dann den öffentlichen Schlüssel zum Eintragen an.
    uses_ssh: ClassVar[bool] = False

    def __init__(self, config: ModuleConfig, context: ModuleContext):
        self.config = config
        self.context = context

    def validate_config(self) -> list[str]:
        """Zusätzliche Prüfungen, die über die Feldtypen hinausgehen.

        Gibt eine Liste verständlicher Fehlermeldungen zurück (leer = alles gut).
        """
        return []

    def test_connection(self) -> Result:
        """Verbindung und Zugangsdaten prüfen, ohne etwas zu verändern."""
        return Result(False, "Dieses Modul bietet keinen Verbindungstest an.")


class DnsModule(BaseModule):
    """DNS-Anbieter für die ACME-Prüfung DNS-01.

    Die eigentliche Arbeit (TXT-Eintrag anlegen und löschen) erledigt lego.
    Das Modul liefert nur den lego-Anbieternamen und die Umgebungsvariablen
    mit den Zugangsdaten.
    """

    kind = ModuleKind.DNS
    # Name des Anbieters in lego (Option --dns), z. B. "ionos"
    lego_provider: ClassVar[str]

    def lego_environment(self) -> dict[str, str]:
        """Umgebungsvariablen für lego, z. B. {"IONOS_API_KEY": "..."}"""
        raise NotImplementedError


class TargetModule(BaseModule):
    """Ziel, an das Zertifikate verteilt werden.

    Config      – Felder einer Ziel-Instanz (Verbindung, Zugangsdaten)
    Assignment  – Felder einer Zuweisung (was genau mit dem Zertifikat passiert,
                  z. B. Pfade, Format, zu belegende Dienste)
    """

    kind = ModuleKind.TARGET
    Assignment: ClassVar[type[ModuleConfig]] = ModuleConfig
    supports_dry_run: ClassVar[bool] = False
    supports_rollback: ClassVar[bool] = False
    # True: cleanup() kann die Dateien einer Zuweisung vom Ziel entfernen.
    supports_cleanup: ClassVar[bool] = False

    def validate_assignment(self, assignment: ModuleConfig) -> list[str]:
        """Zusätzliche Prüfungen einer Zuweisung (wie validate_config)."""
        return []

    def deploy(self, bundle: CertificateBundle, assignment: ModuleConfig, dry_run: bool = False) -> DeployResult:
        """Zertifikat verteilen. Vorher den alten Stand sichern (für rollback).

        dry_run=True: alles prüfen (Verbindung, Rechte, Pfade), aber nichts verändern.
        """
        raise NotImplementedError

    def verify(self, bundle: CertificateBundle, assignment: ModuleConfig) -> Result:
        """Prüfen, ob das Ziel jetzt das neue Zertifikat ausliefert.

        Standard: nicht möglich. Module mit TLS-Dienst prüfen per TLS-Abfrage
        den Fingerprint, siehe modules/common/tls.py (check_served_certificate).
        """
        return Result(True, "Keine Prüfung möglich (Ziel liefert kein TLS aus).")

    def rollback(self, backup: dict, assignment: ModuleConfig) -> Result:
        """Den vor deploy() gesicherten Stand wiederherstellen."""
        return Result(False, "Dieses Modul unterstützt keinen Rücksprung.")

    def cleanup(self, bundle: CertificateBundle | None, assignment: ModuleConfig) -> Result:
        """Dateien einer Zuweisung vom Ziel entfernen (wenn die Zuweisung gelöscht wird).

        Entfernt nur, was CertPilot selbst geschrieben hat, und einen dadurch
        leer gewordenen Ordner. Fremde Dateien bleiben unangetastet. bundle
        ist die zuletzt verteilte Version (für die Dateinamen) oder None,
        wenn nie verteilt wurde. Dienste werden dabei nicht neu geladen.
        """
        return Result(False, "Dieses Zielmodul kann keine Dateien vom Ziel entfernen.")
