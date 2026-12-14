# Sicherheit

CertPilot verwaltet private Schlüssel und Zugangsdaten (DNS-APIs, SSH,
Firewalls). Sicherheitslücken bitte **nicht** als öffentliches Issue melden.

## Lücke melden

Auf GitHub im Repository unter **Security → Report a vulnerability** eine
vertrauliche Meldung anlegen. Hilfreich sind:

- betroffene Version (steht unter „Über CertPilot“ und im Changelog),
- Beschreibung und Auswirkung,
- Schritte zum Nachvollziehen, falls möglich.

Ich melde mich so bald wie möglich zurück. CertPilot ist ein privat gepflegtes
Projekt ohne feste Reaktionszeiten.

## Unterstützte Versionen

Sicherheitskorrekturen gibt es nur für die jeweils neueste Version. Ein Update
ist ein Einzeiler, siehe [Installation und Update](docs/installation.md#update).

## Grundsätze

Wie CertPilot Geheimnisse schützt (Verschlüsselung in der Datenbank,
Anmeldung, Rollen, SSH-Schlüssel), steht in der
[Architektur](docs/architektur.md).
