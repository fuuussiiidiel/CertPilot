# CertPilot

[![Tests](https://github.com/fuuussiiidiel/CertPilot/actions/workflows/tests.yml/badge.svg)](https://github.com/fuuussiiidiel/CertPilot/actions/workflows/tests.yml) [![Lizenz: AGPL-3.0](https://img.shields.io/badge/Lizenz-AGPL--3.0-blue.svg)](LICENSE)

CertPilot ist die zentrale Anlaufstelle für TLS-Zertifikate im eigenen Netz. Es

- **holt** Zertifikate automatisch von Let's Encrypt (ACME, DNS-01, auch Wildcards) oder nimmt importierte Zertifikate auf,
- **erneuert** sie rechtzeitig,
- **verteilt** sie im passenden Format an alle Systeme, die sie brauchen (Webserver, Firewalls, Mailserver …),
- **prüft** nach jeder Verteilung per TLS-Abfrage, ob das Ziel wirklich das neue Zertifikat ausliefert,
- **protokolliert** jede Erneuerung und Verteilung und benachrichtigt per E-Mail bei Fehlern und kurz vor Ablauf.

Ziele (z. B. Apache, nginx, Securepoint UTM, Synology DSM, Microsoft Exchange) und DNS-Anbieter (z. B. IONOS, OVH, AutoDNS) sind austauschbare **Module**. Ein neues Modul ist ein neuer Ordner nach Vorlage, der Kern bleibt unverändert.

Domains, DNS-Anbieter, Ziele und Zugangsdaten stehen ausschließlich in der Konfiguration bzw. der Datenbank, nie im Code.

## Oberfläche

Die Oberfläche ist auf Deutsch. Alle Beispieldaten sind erfunden.

**Übersicht:** alle Zertifikate nach Dringlichkeit, Fehler auf einen Blick, Zustand der Installation.

![Übersicht](docs/bilder/uebersicht.png)

| Zertifikat mit Zuweisungen | Zuweisung mit Verteilung und Prüfung | Neues Ziel: Module zur Auswahl |
|---|---|---|
| ![Zertifikat](docs/bilder/zertifikat.png) | ![Zuweisung](docs/bilder/zuweisung.png) | ![Ziele](docs/bilder/ziele.png) |

## Schnellstart

Vollständige Anleitung: [docs/installation.md](docs/installation.md). Kurzfassung auf einem Docker-Host:

Als `root`:

```sh
git clone https://github.com/fuuussiiidiel/CertPilot.git /home/certpilot/app
bash /home/certpilot/app/docker/einrichten.sh
```

Das Einrichtungsskript fragt Adresse, Port und Namen der Oberfläche ab, legt Benutzer `certpilot`, Ordner und `.env` mit zufälligen Geheimnissen an, startet CertPilot, prüft alles und legt auf Wunsch den ersten Administrator an. Mit `--pruefen` prüft es eine bestehende Installation, ohne etwas zu ändern. Die Oberfläche ist ausschließlich per HTTPS erreichbar (anfangs mit selbstsigniertem Zertifikat).

## Sicherheit

Sicherheitslücken bitte vertraulich melden, siehe [SECURITY.md](SECURITY.md).

## Dokumentation

Die Dokumentation liegt im Ordner [docs/](docs/README.md).

## Fremdkomponenten

| Komponente | Zweck | Version | Lizenz |
|---|---|---|---|
| [lego](https://github.com/go-acme/lego) | ACME-Client: Zertifikate von Let's Encrypt über DNS-01 holen | 4.35.2 | MIT |
| [PostgreSQL](https://www.postgresql.org/) (Docker-Image `postgres`) | Datenbank | 18 | PostgreSQL License |
| [Python](https://www.python.org/) (Docker-Image `python:3.13-slim`) | Laufzeitumgebung | 3.13 | PSF License |
| [FastAPI](https://fastapi.tiangolo.com/) | Web-Framework (JSON-API unter `/api`, liefert die Oberfläche aus) | 0.168.0 | MIT |
| [Starlette](https://www.starlette.io/) | Grundlage von FastAPI (wird mitinstalliert) | 1.10.0 | BSD-3-Clause |
| [Uvicorn](https://www.uvicorn.org/) | Webserver für die Anwendung | 0.56.0 | BSD-3-Clause |
| [Pydantic](https://docs.pydantic.dev/) / [pydantic-settings](https://github.com/pydantic/pydantic-settings) | Prüfung von Konfiguration und Eingaben | 2.14.4 / 2.16.4 | MIT |
| [SQLAlchemy](https://www.sqlalchemy.org/) | Datenbankzugriff | 2.1.10 | MIT |
| [psycopg](https://www.psycopg.org/) | PostgreSQL-Treiber | 3.3.10 | LGPL-3.0 |
| [Alembic](https://alembic.sqlalchemy.org/) | Datenbank-Migrationen bei Updates | 1.20.1 | MIT |
| [argon2-cffi](https://argon2-cffi.readthedocs.io/) | Passwort-Hashes (Argon2id) für die Anmeldung | 25.1.0 | MIT |
| [cryptography](https://cryptography.io/) | Verschlüsselung der Zugangsdaten (AES-256-GCM, HKDF) | 51.0.1 | Apache-2.0 oder BSD-3-Clause |
| [Paramiko](https://www.paramiko.org/) | SSH-Verbindungen zu Zielservern (SFTP, Befehle) | 5.1.0 | LGPL-2.1 |
| [bcrypt](https://github.com/pyca/bcrypt) / [PyNaCl](https://github.com/pyca/pynacl) / [Invoke](https://www.pyinvoke.org/) | Abhängigkeiten von Paramiko (werden mitinstalliert) | 5.1.0 / 1.6.2 / 3.0.3 | Apache-2.0 / Apache-2.0 / BSD-2-Clause |
| [python-multipart](https://github.com/Kludex/python-multipart) | Auswertung von Datei-Uploads (Zertifikatsimport) | 0.0.34 | Apache-2.0 |
| [segno](https://github.com/heuer/segno) | QR-Code für die Einrichtung der Zwei-Faktor-Anmeldung (lokal erzeugt) | 1.6.6 | BSD-3-Clause |
| [pypsrp](https://github.com/jborean93/pypsrp) | PowerShell-Remoting (WinRM) für das Exchange-Modul | 0.9.1 | MIT |
| [pyspnego](https://github.com/jborean93/pyspnego) | Kerberos-Anmeldung und Nachrichtenverschlüsselung für WinRM | 0.13.0 | MIT |
| [python-gssapi](https://github.com/pythongssapi/python-gssapi) / [pykrb5](https://github.com/jborean93/pykrb5) | Anbindung an die Kerberos-Bibliothek (MIT Kerberos, `libkrb5`) | 1.12.0 / 0.10.0 | ISC / MIT |
| [Requests](https://requests.readthedocs.io/) / urllib3 / idna / charset-normalizer / certifi | HTTP für WinRM (Abhängigkeiten von pypsrp, werden mitinstalliert) | 2.34.2 / 2.8.0 / 3.22 / 3.5.3 / 2026.11.20 | Apache-2.0 / MIT / BSD-3-Clause / MIT / MPL-2.0 |
| [MIT Kerberos](https://web.mit.edu/kerberos/) (Debian-Pakete `libkrb5-3`, `libgssapi-krb5-2`) | Kerberos-Bibliothek im Image | 1.21 | MIT |
| [markdown-it-py](https://github.com/executablebooks/markdown-it-py) / [mdurl](https://github.com/executablebooks/mdurl) | Anzeige der Dokumentation unter „Hilfe“ | 4.3.0 / 0.1.2 | MIT |
| [Node.js](https://nodejs.org/) (Docker-Image `node:22-slim`) | Baut die Oberfläche beim Image-Bau, nicht im fertigen Image | 22 | MIT |
| [React](https://react.dev/) / react-dom | Weboberfläche | 19.3.1 | MIT |
| [React Router](https://reactrouter.com/) | Seiten und Adressen der Oberfläche | 7.18.5 | MIT |
| [TanStack Query](https://tanstack.com/query) | Laden und Aktualisieren der Daten von der API | 5.107.1 | MIT |
| [Tailwind CSS](https://tailwindcss.com/) / tw-animate-css | Gestaltung | 4.3.5 / 1.4.0 | MIT |
| [shadcn/ui](https://ui.shadcn.com/) mit [Radix UI](https://www.radix-ui.com/) | Bedienelemente (Vorlagen im Quelltext unter `frontend/src/components/ui/`) | radix-ui 1.8.1 | MIT |
| [Lucide](https://lucide.dev/) | Symbole | 1.70.0 | ISC |
| [Sonner](https://sonner.emilkowal.ski/) | Hinweismeldungen | 2.0.8 | MIT |
| [next-themes](https://github.com/pacocoursey/next-themes) | Hell/Dunkel/System | 0.4.6 | MIT |
| [class-variance-authority](https://cva.style/) / [clsx](https://github.com/lukeed/clsx) / [tailwind-merge](https://github.com/dcastil/tailwind-merge) | CSS-Klassen zusammensetzen | 0.7.1 / 2.1.1 / 3.7.0 | Apache-2.0 / MIT / MIT |
| [Vite](https://vite.dev/) / [TypeScript](https://www.typescriptlang.org/) | Bauen der Oberfläche (nur Image-Bau und Entwicklung) | 8.3.6 / 5.9.3 | MIT / Apache-2.0 |
| [pytest](https://pytest.org/) | Tests (nur Entwicklung) | 9.2.0 | MIT |
| [httpx2](https://github.com/pydantic/httpx2) | HTTP-Client für Tests der API (nur Entwicklung) | 2.18.1 | BSD-3-Clause |

Bei jeder Änderung an Abhängigkeiten (`pyproject.toml`, `frontend/package.json`, `Dockerfile`, `docker-compose.yml`) wird diese Tabelle angepasst, ebenso die Liste auf der Seite „Über CertPilot“ (`frontend/src/lib/about.ts`).

## Lizenz

Copyright © 2026 Sebastian Stangneth

CertPilot ist freie Software unter der [GNU Affero General Public License Version 3](LICENSE) (AGPL-3.0-only).

Zusatzbedingung nach § 7(b) AGPLv3: Der Urhebervermerk „© <Jahr> Sebastian Stangneth“ muss in der Oberfläche erhalten und gut sichtbar bleiben, und zwar (a) im dauerhaft sichtbaren Navigationsbereich (Seitenleiste oder Fußzeile) und (b) auf der Seite „Über CertPilot“ oder einer entsprechenden Seite. Geänderte Fassungen dürfen weitere Vermerke ergänzen, diesen aber nicht entfernen, verstecken oder verändern. Verbindlich ist der englische Wortlaut am Ende der Datei [LICENSE](LICENSE).
