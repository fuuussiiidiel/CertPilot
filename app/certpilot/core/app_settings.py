"""Einstellungen, die in der Weboberfläche gepflegt werden.

Technische Einstellungen (Datenbank, Ports, Hauptschlüssel) stehen in der
.env (settings.py). Alles, was man im Betrieb ändern möchte, steht hier.
Die Felder werden wie bei Modulen beschrieben; daraus entsteht das Formular
auf der Seite „Einstellungen“.
"""

import re
from typing import Literal

from pydantic import field_validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from certpilot.core.events import record_event
from certpilot.db.models import AppSetting
from certpilot.modules.fields import ModuleConfig, field

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
# DNS-Server: IPv4, Hostname oder IPv6 in eckigen Klammern, jeweils optional mit :Port
RESOLVER_PATTERN = re.compile(r"^(\d{1,3}(\.\d{1,3}){3}|[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?|\[[0-9A-Fa-f:.]+\])(:\d{1,5})?$")
IPV6_PATTERN = re.compile(r"^[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*$")

# ACME-Server von Let's Encrypt
ACME_SERVERS = {
    "staging": "https://acme-staging-v02.api.letsencrypt.org/directory",
    "production": "https://acme-v02.api.letsencrypt.org/directory",
}


class AppSettings(ModuleConfig):
    acme_email: str = field(
        "E-Mail-Adresse für Let's Encrypt",
        "Wird für das Let's-Encrypt-Konto verwendet. Let's Encrypt schreibt nur bei "
        "wichtigen Änderungen an diese Adresse.",
        default="",
        placeholder="admin@example.org",
    )
    acme_server: Literal["staging", "production"] = field(
        "Let's-Encrypt-Umgebung",
        "Zum Ausprobieren die Testumgebung verwenden: Sie stellt Zertifikate aus, denen "
        "Browser nicht vertrauen, hat aber großzügige Limits. Für echte Zertifikate auf "
        "„Produktion“ umstellen.",
        default="staging",
        choices={"staging": "Testumgebung (Staging)", "production": "Produktion (echte Zertifikate)"},
    )
    dns_resolvers: str = field(
        "DNS-Server für die Prüfung",
        "Leer lassen im Normalfall. Über diese DNS-Server ermittelt CertPilot, welche Nameserver für die "
        "Domain zuständig sind, und fragt dann dort nach dem TXT-Eintrag. Nötig, wenn das interne DNS "
        "(z. B. Active Directory) dieselbe Domain ebenfalls führt (Split-DNS): Dann hier öffentliche "
        "DNS-Server eintragen, z. B. 1.1.1.1, 9.9.9.9. Mehrere durch Komma trennen, Port optional (:53).",
        default="",
        placeholder="1.1.1.1, 9.9.9.9",
    )
    renew_days_before: int = field(
        "Erneuern ab … Tagen vor Ablauf",
        "Let's-Encrypt-Zertifikate gelten 90 Tage. Empfohlen: 30.",
        default=30,
        ge=5,
        le=60,
    )
    backup_daily: bool = field(
        "Täglich sichern",
        "Legt jeden Tag eine Sicherung der Datenbank in /home/certpilot/backups ab.",
        default=True,
    )
    backup_keep: int = field(
        "Automatische Sicherungen aufbewahren",
        "Anzahl der neuesten automatischen Sicherungen, die erhalten bleiben. Von Hand erstellte bleiben immer.",
        default=14,
        ge=1,
        le=365,
    )
    two_factor_policy: Literal["optional", "admins", "all"] = field(
        "Zwei-Faktor-Anmeldung",
        "Wer ohne eingerichtete Zwei-Faktor-Anmeldung angemeldet ist, kann bei Pflicht nur noch "
        "„Mein Konto“ öffnen, bis sie eingerichtet ist.",
        default="optional",
        choices={"optional": "Freiwillig", "admins": "Pflicht für Administratoren", "all": "Pflicht für alle"},
    )
    check_interval: Literal["off", "6", "12", "24", "168"] = field(
        "Zuweisungen regelmäßig prüfen",
        "Prüft, ob jedes Ziel noch die verteilte Version ausliefert (z. B. per TLS-Abfrage). "
        "So fällt auf, wenn ein Dienst nach einem Neustart oder einer Wiederherstellung wieder ein altes "
        "Zertifikat nutzt. Bei Abweichung gibt es eine Mail wie bei Fehlern.",
        default="24",
        choices={"off": "Aus", "6": "Alle 6 Stunden", "12": "Alle 12 Stunden", "24": "Täglich",
                 "168": "Wöchentlich"},
    )
    check_redeploy: bool = field(
        "Bei Abweichung neu verteilen",
        "Schlägt die regelmäßige Prüfung fehl, verteilt CertPilot die Zuweisung einmal neu "
        "(nur bei Zuweisungen mit „automatisch verteilen“).",
        default=False,
    )

    @field_validator("acme_email")
    @classmethod
    def _email(cls, value: str) -> str:
        value = value.strip()
        if value and not EMAIL_PATTERN.match(value):
            raise ValueError("Keine gültige E-Mail-Adresse")
        return value


    @field_validator("dns_resolvers")
    @classmethod
    def _resolvers(cls, value: str) -> str:
        entries = [e for e in re.split(r"[,\s]+", value.strip()) if e]
        for entry in entries:
            if IPV6_PATTERN.match(entry):
                continue  # IPv6 ohne Port
            if not RESOLVER_PATTERN.match(entry):
                raise ValueError(f"„{entry}“ ist keine gültige Adresse eines DNS-Servers")
        return ", ".join(entries)

    def resolver_list(self) -> list[str]:
        return [e for e in self.dns_resolvers.split(", ") if e]


def load(db: Session) -> AppSettings:
    """Aktuelle Einstellungen; fehlende Werte bekommen den Standardwert."""
    stored = {row.key: row.value for row in db.scalars(select(AppSetting))}
    known = {k: v for k, v in stored.items() if k in AppSettings.model_fields}
    return AppSettings.model_validate(known)


def save(db: Session, new: AppSettings, username: str) -> list[str]:
    """Speichert geänderte Werte und gibt die Namen der geänderten Felder zurück."""
    old = load(db)
    changed = []
    for name in AppSettings.model_fields:
        value = getattr(new, name)
        if value == getattr(old, name):
            continue
        row = db.get(AppSetting, name)
        if row is None:
            db.add(AppSetting(key=name, value=value))
        else:
            row.value = value
        changed.append(name)
    if changed:
        labels = ", ".join(AppSettings.model_fields[n].title for n in changed)
        record_event(db, "einstellungen", "geaendert", True, f"Geändert: {labels}", username)
    return changed
