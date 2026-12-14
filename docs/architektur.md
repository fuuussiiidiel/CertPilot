# Architektur

## Ziele

- CertPilot ist die **zentrale Stelle für alle Zertifikate** im Netz, nicht nur für eine Wildcard.
- **Nichts Umgebungsspezifisches im Code.** Domains, DNS-Anbieter, Ziele und Zugangsdaten kommen aus `.env` und Datenbank.
- **Wartbarkeit vor Cleverness.** Klare Struktur, sprechende Namen, bewährte Fremdkomponenten statt Eigenbau.

## Begriffe

| Begriff | Bedeutung |
|---|---|
| **Zertifikat** | Ein verwaltetes Zertifikat mit seinen Namen (z. B. `*.example.org` und `example.org`). Jede erneuerte Fassung wird als **Version** archiviert. |
| **Quelle** | Woher ein Zertifikat kommt: *ACME* (Let's Encrypt über DNS-01, mit einem DNS-Modul) oder *Import* (gekauft, interne CA). Quellen sind Module. |
| **DNS-Modul** | Spricht mit der API eines DNS-Anbieters, um die ACME-Prüfung (DNS-01) zu bestehen. Technisch übergibt es Zugangsdaten an lego. |
| **Zielmodul** | Weiß, wie ein Zertifikat auf eine Art von System kommt (Apache, nginx, Securepoint UTM, Synology DSM, Exchange, Datei per SSH …). |
| **Ziel-Instanz** | Ein konkretes System, z. B. „Apache Reverse Proxy“ = Zielmodul *Apache* + Verbindungsdaten. Ein Modul kann beliebig viele Instanzen haben. |
| **Zuweisung** | Verbindet ein Zertifikat mit einer Ziel-Instanz und legt fest, *wie* verteilt wird (Format, Pfade, Dienste auf dem Zielsystem wie „Mail-Relay“). Eine Ziel-Instanz kann mehrere Zuweisungen haben. |
| **Format** | Darstellung für das Ziel: PEM einzeln, Fullchain, Schlüssel+Zertifikat kombiniert, PKCS#12/PFX, DER … Die Umwandlung übernimmt der Kern. |

## Überblick

```
┌───────────────────── Container "app" ──────────────────────┐
│  Weboberfläche (React, Deutsch, Login) + JSON-API /api     │
│  Planer: stündlich Ablauf prüfen → erneuern → verteilen    │
│  Kern                                                      │
│   • Zertifikatsverwaltung (lego, Ablage, Archiv)           │
│   • Verteilung: Trockenlauf → Sicherung → Verteilen        │
│     → Prüfen per TLS → bei Fehler Rücksprung               │
│   • Formate, Protokoll/Historie, E-Mail                    │
│   • Modul-Registry (findet Module automatisch)             │
│  Module: dns/*, targets/*, sources/*                       │
└──────────────┬─────────────────────────────────────────────┘
               │
┌──────────────▼───────┐        Zielsysteme (SSH, später WinRM/API)
│ Container "db"       │
│ PostgreSQL 18        │
└──────────────────────┘
```

## Modulsystem

Das Modulsystem ist der wichtigste Teil der Architektur.

- Jedes Modul ist ein **eigener Ordner** unter `app/certpilot/modules/<art>/<name>/`. Die Registry findet neue Ordner beim Start automatisch, am Kern muss nichts geändert werden.
- Jedes Modul beschreibt seine **Konfigurationsfelder** selbst (Pydantic-Modelle mit Bezeichnung, Hilfetext und Markierung „geheim“). Daraus erzeugt die Weboberfläche die Formulare.
  - Zielmodule haben zwei Feldgruppen: **Verbindung** (je Ziel-Instanz) und **Zuweisung** (je Zuweisung, z. B. Pfade oder zu belegende Dienste).
- Geheime Felder werden einzeln verschlüsselt in der Datenbank gespeichert. Der Hauptschlüssel ist `CERTPILOT_SECRET_KEY`.

Einheitliche Schnittstelle der Zielmodule:

| Methode | Aufgabe |
|---|---|
| `validate_config` | Konfiguration prüfen, bevor gespeichert wird |
| `test_connection` | Verbindung und Rechte auf dem Zielsystem prüfen |
| `deploy` | Zertifikat verteilen, optional als Trockenlauf; legt vorher eine Sicherung an |
| `verify` | Prüfen, ob das Ziel das neue Zertifikat ausliefert (Standard: TLS-Abfrage, Vergleich von SHA-256-Fingerprint und Ablaufdatum) |
| `rollback` | Altes Zertifikat aus der Sicherung wiederherstellen |
| `cleanup` | Beim Löschen einer Zuweisung auf Wunsch die eigenen Dateien und den leeren Zielordner vom Ziel entfernen |

Die genaue Schnittstelle, die Feldtypen und die Vorlagen beschreibt [Neues Modul schreiben](neues-modul.md).

Technischer Ablauf:

| Baustein | Datei | Aufgabe |
|---|---|---|
| Basisklassen | `modules/base.py` | `DnsModule`, `TargetModule`, `Result`, `DeployResult`, `ModuleContext` |
| Feldbeschreibung | `modules/fields.py` | `ModuleConfig`, `field()`, Markierung geheimer Felder |
| Registry | `modules/registry.py` | findet Modulordner, prüft sie, sammelt Fehler statt abzustürzen |
| Formularfelder | `api/fields.py` | Pydantic-Modell → Feldbeschreibung (JSON) für die Oberfläche, gesendete Werte → Modell |
| Ablage | `core/instances.py` | Instanzen speichern, geheime Felder einzeln verschlüsseln, Modulobjekt mit entschlüsselter Konfiguration erzeugen |
| Formate | `core/formats/` | PEM einzeln, Fullchain, kombiniert, PKCS#12, DER (je Datei automatisch geladen) |
| Zertifikat | `core/bundle.py` | `CertificateBundle`: Zertifikat, Kette, Schlüssel und abgeleitete Angaben |

## Zertifikate und Ausstellung

| Baustein | Datei | Aufgabe |
|---|---|---|
| Verwaltung | `core/certificates.py` | Domains prüfen, Import (PEM, DER, PKCS#12), Versionen speichern (Schlüssel verschlüsselt), Dateiablage unter `/certs`, Fälligkeit |
| ACME | `core/acme.py` | Aufruf von lego: Befehlszeile, Umgebung (nur Zugangsdaten des DNS-Moduls und wenige freigegebene Variablen), Ergebnis einlesen, Log schreiben |
| Ablauf | `core/issuing.py` | Einstellungen und DNS-Zugang lesen, lego aufrufen, Version speichern, Protokoll und Fehler beim Zertifikat |
| Hintergrund | `core/jobs.py` | Warteschlange (ein Thread, eine Ausstellung zur Zeit) und Planer (stündlich `due_for_renewal`) |

Ablauf einer Ausstellung:

```
Oberfläche „Jetzt ausstellen“ ─┐
Planer (stündlich, fällig) ────┴─► Warteschlange ─► issuing.issue_certificate
   ├─ Einstellungen (E-Mail, Umgebung) + DNS-Modul (lego-Anbieter, Zugangsdaten)
   ├─ lego --dns <anbieter> --domains … run   (Zugangsdaten nur als Umgebungsvariablen)
   ├─ Ergebnis einlesen → neue CertificateVersion (DB) + Dateien unter /certs/<ordner>/
   └─ Protokoll; bei Fehler: last_error am Zertifikat, neuer Versuch frühestens nach 6 Stunden
```

## Zuweisungen und Verteilung

Eine **Zuweisung** verbindet ein Zertifikat mit einem Ziel und enthält die
Einstellungen für genau diese Kombination (Format, Zielordner, Prüfadresse …).
Ihre Felder beschreibt das Zielmodul (`Assignment`-Klasse), die Oberfläche baut
das Formular daraus.

| Baustein | Datei | Aufgabe |
|---|---|---|
| Zuweisungen | `core/assignments.py` | Speichern (Prüfung über `validate_assignment`, Geheimnisse verschlüsselt), Modulobjekt bauen, offene Verteilungen finden, Dateien beim Löschen entfernen (`cleanup_all`) |
| Ablauf | `core/deploy.py` | deploy → verify → bei Fehler rollback; Verlauf (`deployments`) und Protokoll; Fälligkeit für den Planer |
| SSH | `modules/common/ssh.py` | Verbindung über Paramiko (`open_client`: Schlüssel oder Passwort), Server-Schlüssel (`known_hosts` je Ziel), atomares Schreiben per SFTP |
| SSH-Ziele | `modules/common/ssh_target.py` | Gemeinsame Basis für Linux-Server, Apache, nginx: Sicherung, Schreiben, Befehle, Rückgängig, Prüfung |
| Securepoint UTM | `modules/targets/securepoint/` | CLI der UTM per SSH (`utm.py`: JSON-Modus für den Import, Textbefehle für Variablen und Neustarts), Zuordnung der Dienste zu UTM-Variablen (`module.py`) |
| Synology DSM | `modules/targets/synology/` | Web-API von DSM über HTTPS (`dsm.py`: Anmeldung, Fingerprint-Prüfung des NAS-Zertifikats, Multipart-Import, TOTP), Plan aus Quellen und umzuhängenden Diensten (`module.py`) |
| Microsoft Exchange | `modules/targets/exchange/` | PowerShell-Skripte mit dem Exchange-Snap-in (`api.py`: Stand lesen, PFX importieren, Dienste einschalten, JSON-Antworten), Ablauf, Prüfung und Proxy-Vergleich (`module.py`) |
| WinRM | `modules/common/winrm.py` | PowerShell-Remoting über pypsrp, nur Kerberos (eigene `krb5.conf` je Verbindung, Ticket nur im Speicher), Nachrichten immer verschlüsselt, verständliche Fehlermeldungen |
| Regelmäßige Prüfung | `core/checks.py` | Fällige Zuweisungen finden (Abstand aus den Einstellungen), `Modul.verify()` mit der verteilten Version aufrufen, Ergebnis in `assignments.check_*` speichern, Mail und Entwarnung (`notify.check_finished`) |
| TLS-Prüfung | `modules/common/tls.py` | Ausgeliefertes Zertifikat abrufen (TLS direkt oder per STARTTLS für SMTP, IMAP, POP3, FTP; „auto“ nach Port) und Fingerprint vergleichen |
| SSH-Schlüssel | `core/ssh_keys.py` | Ed25519-Schlüssel der Installation erzeugen und verschlüsselt in `app_settings` ablegen |

Ablauf einer Verteilung:

```
neue Version (Ausstellung, automatisch) ─┐
Planer (stündlich, Version veraltet) ────┼─► Warteschlange ─► deploy.run_deployment
„Jetzt verteilen“ / „Trockenlauf“ ───────┘
   ├─ Modul.deploy()   SSH-Ziele: alte Dateien lokal sichern, fehlenden Zielordner anlegen, neue Dateien atomar
   │                   schreiben, Prüfbefehl, Neuladen
   ├─ Modul.verify()   Dateien vergleichen, TLS-Fingerprint prüfen
   ├─ bei Fehler: Modul.rollback() mit der Sicherung aus deploy()
   └─ Eintrag in deployments (Einzelschritte), Protokoll; nach Fehler neuer Versuch frühestens nach 1 Stunde
```

Der Planer reiht außerdem Prüfungen ein (`checks.due_checks`): jede Zuweisung,
deren letzte Verteilung geklappt hat, die aktuell ist und deren letzte Prüfung
älter als der eingestellte Abstand ist. Eine erfolgreiche Verteilung zählt als
Prüfung. Schlägt eine Prüfung fehl und ist „Bei Abweichung neu verteilen“ an,
wird die Zuweisung einmal neu verteilt.

Eine Zuweisung gilt als aktuell, wenn `deployed_version_id` auf die neueste
Version zeigt. Ändert sich die Konfiguration der Zuweisung, wird sie wieder
als offen markiert.

Beim Löschen einer Zuweisung, eines Ziels oder eines Zertifikats entscheidet
der Benutzer, ob die Dateien auf den Zielen entfernt werden (`remove_files=true`
an der API). Dann ruft `assignments.cleanup_all` für jede betroffene Zuweisung
`Modul.cleanup()` auf, **bevor** etwas aus der Datenbank gelöscht wird. Schlägt
eine davon fehl, wird nichts gelöscht. Was entfernt wurde, steht im Protokoll.

CertPilot läuft bewusst als **ein** Prozess (ein uvicorn-Worker). Warteschlange
und Planer sind Threads in diesem Prozess. Mehrere Worker würden sie
vervielfachen.

## Datenbank

PostgreSQL, Zugriff über SQLAlchemy. Das Schema wird mit **Alembic** versioniert:

- Die Migrationsskripte liegen unter `app/certpilot/db/migrations/versions/`, nummeriert (`0001_…`, `0002_…`).
- Beim Start des Containers (`certpilot serve`) werden fehlende Migrationen automatisch ausgeführt. Ein Update ist damit „neues Image starten“.
- Alle Zeitstempel werden in UTC gespeichert (Typ `UTCDateTime`), die Oberfläche zeigt sie in der Zeitzone `TZ` an.

| Tabelle | Inhalt |
|---|---|
| `users` | Benutzer der Weboberfläche (Argon2id-Passwort-Hash, Fehlversuche, Sperre, Rolle, aktiv, Profil, Zwei-Faktor-Geheimnis verschlüsselt, Wiederherstellungscodes als Hash) |
| `auth_challenges` | Zwischenschritt der Anmeldung mit zweitem Faktor (Hash des Tokens, Ablauf, Versuche) |
| `login_sessions` | Angemeldete Sitzungen (nur SHA-256-Hash des Cookie-Tokens, CSRF-Token, Ablaufzeit) |
| `events` | Ereignisprotokoll (Zeit, Bereich, Aktion, Ergebnis, Benutzer, Meldung, Details) |
| `module_instances` | Ziele und DNS-Zugänge: Art, Modul, Name, Konfiguration als JSON (geheime Felder verschlüsselt) |
| `app_settings` | Einstellungen aus der Oberfläche (je Einstellung ein Eintrag; Felder und Standardwerte in `core/app_settings.py`) |
| `certificates` | Verwaltete Zertifikate: Name, Herkunft (`acme`/`import`), Domains, DNS-Zugang, Schlüsseltyp, automatische Erneuerung, Ordner unter `/certs`, letzter Fehler, E-Mail-Vorgaben je Ereignis (`notify_failure`, `notify_success`, `notify_expiry`: `default`/`on`/`off`), eigene Empfänger, Stand der Benachrichtigungen |
| `certificate_versions` | Jede Ausstellung bzw. jeder Import: Metadaten (Gültigkeit, Aussteller, Fingerprint), Zertifikat, Kette, privater Schlüssel (verschlüsselt) |
| `assignments` | Zuweisungen Zertifikat → Ziel: Konfiguration als JSON (geheime Felder verschlüsselt), automatisch verteilen, zuletzt verteilte Version, letztes Ergebnis, Zeit der letzten Fehlermail, letzte regelmäßige Prüfung (Zeit, Ergebnis, Meldung, Einzelschritte, Zeit der letzten Mail) |
| `deployments` | Verlauf jeder Verteilung und jedes Trockenlaufs: Version, Zeit, Benutzer, Anlass, Ergebnis, zurückgerollt, Einzelschritte |

## Sicherheit

| Thema | Umsetzung |
|---|---|
| HTTPS | Die Oberfläche spricht ausschließlich HTTPS (Port 8443 im Container), es gibt keinen HTTP-Port. Beim ersten Start wird ein selbstsigniertes Zertifikat (EC P-256, 825 Tage) unter `data/tls/` erzeugt und vor Ablauf bzw. bei geänderten Namen erneuert (`core/ui_tls.py`). Eigene Zertifikate werden nicht angetastet. Sicherheits-Header: Content-Security-Policy (nur eigene Skripte), X-Frame-Options, X-Content-Type-Options, Referrer-Policy. Bewusst kein HSTS, solange selbstsigniert. |
| Passwörter | Argon2id (argon2-cffi), mindestens 12 Zeichen. Nach 5 Fehlversuchen 15 Minuten Sperre. Die Meldung verrät nicht, ob der Benutzer existiert. |
| Zwei-Faktor-Anmeldung | TOTP nach RFC 6238 (`core/totp.py`, `core/twofactor.py`), Geheimnis verschlüsselt wie Zugangsdaten, QR-Code lokal erzeugt (segno). Jeder Code nur einmal (letzter Zeitschritt gespeichert), ±30 s Toleranz. Nach dem Passwort ein Zwischenschritt (`auth_challenges`, nur Hash, 5 Minuten, 5 Versuche); falsche Codes zählen als Fehlversuche. 10 Wiederherstellungscodes, nur als Argon2-Hash. Pflicht je Einstellung (alle oder Administratoren): Bis zur Einrichtung beantwortet die API alles außer `/api/auth/…` mit 403 und Header `X-CertPilot-2FA: setup-required`. |
| Rollen | Administrator, Bediener, Nur lesen (`users.role`). „Nur lesen“ wird zentral in `api/deps.py` durchgesetzt: jede ändernde Anfrage außerhalb des eigenen Kontos wird abgelehnt (damit auch das Herunterladen privater Schlüssel). Benutzer und Einstellungen nur für Administratoren (`admin_session`). Mindestens ein aktiver Administrator bleibt immer. Reichweite des Bedieners siehe [Bedienung → Benutzer und Rollen](bedienung.md#benutzer-und-rollen): private Schlüssel, Ziele und eigene SSH-Befehle mit dem gemeinsamen SSH-Schlüssel. |
| Anmeldebremse | `core/login_limit.py`: je Absender-Adresse 10 Versuche pro Minute (Passwort und Code zusammen), höchstens 4 gleichzeitige Passwortprüfungen (Semaphore vor Argon2, 5 s Wartezeit). Darüber HTTP 429 mit `Retry-After`. Nur im Speicher des Prozesses. Die Adresse kommt aus der Verbindung; Weiterleitungs-Header gelten nur von 127.0.0.1 (Uvicorn-Standard). |
| Sitzungen und Zwei-Faktor | `login_sessions.second_factor` hält fest, ob die Sitzung den zweiten Faktor bestanden hat; für Benutzer mit Zwei-Faktor-Anmeldung gilt nur eine solche Sitzung (`auth.resolve_session`). Einrichten beendet alle anderen Sitzungen und erneuert die eigene. Passwortwechsel, Reset, Deaktivieren und 2FA-Reset beenden Sitzungen und offene Zwischenschritte (`auth.end_all_sessions`). Einmalverwendung von Codes, Wiederherstellungscodes, Versuchszähler und Abschluss des Zwischenschritts sind bedingte UPDATE/DELETE-Anweisungen, damit gleichzeitige Anfragen (FastAPI führt synchrone Endpunkte parallel in Threads aus) nichts doppelt durchbringen. |
| SSH-Dateien | `SshHost.write_file`: temporäre Datei mit Zufallsnamen exklusiv angelegt (O_CREAT\|O_EXCL, Rechte 600 schon im OPEN-Paket, folgt keinem Symlink), Inhalt erst danach, Gruppe mit `chgrp -h`, endgültige Rechte über das Handle, dann atomar umbenannt; bei Fehlern wird die temporäre Datei entfernt. Zielordner sollen nicht für fremde Benutzer beschreibbar sein. |
| Sitzungen | Zufälliges Token im Cookie (`HttpOnly`, `SameSite=Strict`, `Secure`). In der DB liegt nur der Hash. Abmelden oder Passwortänderung löscht die Sitzungen sofort. |
| CSRF | Jede ändernde Anfrage an `/api` (POST, PUT, PATCH, DELETE) muss den Header `X-CertPilot-Request: 1` tragen, sonst Antwort 403. Ein fremder Browser-Tab kann diesen Header nicht setzen (kein CORS). Schickt der Browser einen `Origin`-Header, muss er zur aufgerufenen Adresse passen. Zusammen mit `SameSite=Strict` reicht das ohne Formular-Token (Spalte `csrf_token` ist seit 0.8.0 ungenutzt). |
| Zugangsdaten zu Zielen und DNS-Anbietern, private Schlüssel | Verschlüsselt mit AES-256-GCM (`core/crypto.py`). Der Schlüssel wird per HKDF-SHA256 aus `CERTPILOT_SECRET_KEY` abgeleitet, gespeichert im Format `v1:<Base64>`. Ohne Hauptschlüssel sind die Werte nicht lesbar. |
| lego | Bekommt nur die Zugangsdaten des gewählten DNS-Zugangs und wenige freigegebene Variablen (Proxy, Zeitzone), nicht `CERTPILOT_SECRET_KEY` oder `POSTGRES_PASSWORD`. Zugangsdaten nie auf der Kommandozeile. |
| Dateiablage | Zertifikatsordner 700, Dateien 600, nur für `certpilot` lesbar. |
| SSH | Ein Ed25519-Schlüssel je Installation, privater Teil verschlüsselt in der DB. Server-Schlüssel werden nur beim „Verbindung testen“ gelernt, sonst wird jeder unbekannte oder geänderte Schlüssel abgelehnt. Kein SSH-Agent, keine Schlüssel aus Dateien. Auf dem Zielserver empfohlen: eigener Benutzer, sudo nur für genau die nötigen Befehle (`sudo -n`). |
| Sicherung | `core/backup.py`: alle Tabellen außer Sitzungen als gzip-JSON, dazu ACME-Konto, `known_hosts` und `tls_fingerprints.json` aus `/data` (feste Auswahl `allowed_file`, auch beim Einspielen). Format 2: geheime Tabellenwerte bleiben verschlüsselt, jede Datei wird mit dem Hauptschlüssel verschlüsselt (Pfad im Klartext an den Inhalt gebunden). Ein verschlüsselter Prüfwert und die Probe-Entschlüsselung aller Dateien erkennen einen falschen Hauptschlüssel, bevor etwas gelöscht wird. Format 3 (seit 0.26.0): HMAC-SHA256 über das ganze Dokument (Schlüssel per HKDF aus dem Hauptschlüssel), vor jeder Änderung geprüft; vorher werden auch alle verschlüsselten Tabellenwerte probeweise entschlüsselt. Gelesen wird in einer READ-ONLY-Transaktion mit REPEATABLE READ. Eingespielt wird in einer einzigen Transaktion (Löschen, Schema, Einfügen, Migration), davor automatisch eine Sicherung des aktuellen Stands. Format 1 (bis 0.21.0, Dateien nur Base64) und 2 (ohne Prüfsumme) werden mit Hinweis weiter eingespielt. Dateien mit Rechten 600. Herunterladen und Löschen nur für Administratoren, protokolliert. Einspielen nur per Kommandozeile. |
| E-Mail | SMTP über smtplib (`core/mail.py`): STARTTLS, TLS oder unverschlüsselt, Zertifikatsprüfung abschaltbar. Einstellungen in `app_settings` (Schlüssel `mail`), SMTP-Passwort verschlüsselt wie Zugangsdaten. Regeln in `core/notify.py`: nur Läufe im Hintergrund, Fehler höchstens alle 24 Stunden je Zertifikat bzw. Zuweisung plus Entwarnung, Ablaufwarnung je Schwelle und Version (`certificates.notify_state`). Fehler beim Versand landen im Protokoll und ändern nie das Ergebnis einer Verteilung oder Erneuerung. |
| Protokoll | Passwörter und Schlüssel werden nie protokolliert. Downloads von Zertifikaten (mit Schlüssel) werden protokolliert. |

## Ablage

| Container-Pfad | Host-Pfad | Inhalt |
|---|---|---|
| `/var/lib/postgresql` (db) | `/home/certpilot/postgres` | Datenbank |
| `/data` | `/home/certpilot/data` | Arbeitsdaten: HTTPS-Zertifikat der Oberfläche (`tls/`), lego mit ACME-Konto (`lego/`), Arbeitsordner der Module (`module/<art>/<nr>/`, bei SSH-Zielen `known_hosts` und `sicherungen/`) |
| `/certs` | `/home/certpilot/certs` | Zertifikate je Ordner, jede Version mit `cert.pem`, `chain.pem`, `fullchain.pem`, `privkey.pem`; Verweis `aktuell` |
| `/backups` | `/home/certpilot/backups` | Sicherungen (`certpilot-auto-…` automatisch, `certpilot-…` von Hand) |
| `/logs` | `/home/certpilot/logs` | Protokolldateien, u. a. die Ausgabe jedes lego-Laufs (`lego/`) |

## Projektstruktur

```
├── README.md               Überblick, Fremdkomponenten
├── Dockerfile              Container-Image (Python + lego)
├── docker-compose.yml      App + PostgreSQL
├── .env.example            Vorlage für /home/certpilot/.env
├── pyproject.toml          Python-Paket und feste Abhängigkeitsversionen
├── docker/                 einrichten.sh (Einrichtung und Prüfung des Hosts), install_lego.py (Image-Bau)
├── app/certpilot/
│   ├── main.py             Einstiegspunkt der Webanwendung
│   ├── cli.py              Kommandozeile (serve, migrate, benutzer-anlegen, benutzer-liste, passwort-setzen, 2fa-zuruecksetzen, sicherung-erstellen, sicherung-einspielen)
│   ├── settings.py         Einstellungen aus Umgebungsvariablen
│   ├── core/               Kernlogik: status, auth, crypto, events, certificates, acme, issuing, jobs, checks, backup, mail, notify …
│   ├── db/                 Tabellen (models.py), Verbindung, Migrationen (migrations/)
│   ├── modules/            Modulsystem: base, fields, registry; dns/, targets/, common/
│   ├── testing.py          Hilfen für Tests (Testzertifikat mit Kette)
│   └── api/                JSON-API (routes_*.py), Anmeldung/CSRF (deps.py), Ausgabe (serialize.py)
├── frontend/             Weboberfläche: React + TypeScript (src/pages, src/components, src/lib)
├── conftest.py             gemeinsame Test-Einstellungen
├── tests/                  Tests der Kernlogik (Modultests liegen im jeweiligen Modulordner)
└── docs/                   Dokumentation
```

## Technische Entscheidungen

| Entscheidung | Begründung |
|---|---|
| Python + FastAPI als JSON-API | Gut lesbar, gute Bibliotheken für SSH und WinRM (spätere Module). |
| Oberfläche mit React, Vite, Tailwind CSS und shadcn/ui | Verbreitete, gut gepflegte Bausteine; die Bedienelemente liegen als Quelltext im Projekt und lassen sich anpassen. Die Oberfläche wird beim Image-Bau in einer eigenen Stufe (Node 22) gebaut; im fertigen Image liegen nur die statischen Dateien, kein Node. |
| lego als ACME-Client | Eine einzelne Binärdatei, unterstützt IONOS und OVH (und über 150 weitere DNS-Anbieter). Zugangsdaten werden pro Aufruf als Umgebungsvariablen übergeben und landen nicht als Klartextdatei auf der Platte. |
| PostgreSQL 18 | Bewährt. Seit Version 18 liegen die Daten unter `/var/lib/postgresql/18/…`, was spätere Upgrades vereinfacht. |
| Container laufen mit der Benutzer-ID von `certpilot` | Alle Dateien unter `/home/certpilot` gehören einem Benutzer, keine Root-Dateien. |
| Nur Bind-Mounts | Eine Sicherung von `/home/certpilot` reicht. |
| lego-Download mit fester Prüfsumme | Das Image enthält genau die geprüfte Version. |

## Entwicklung

Tests lokal ausführen (Python 3.12 oder neuer). gssapi und krb5 (Exchange-Modul)
werden dabei gegen MIT Kerberos gebaut, unter Debian/Ubuntu vorher
`apt install gcc libkrb5-dev`:

```sh
python -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```

Oberfläche entwickeln (Node 22): Das Backend läuft (z. B. im Container auf Port 8443), Vite leitet `/api` dorthin weiter:

```sh
cd frontend && npm ci && npm run dev
```

Danach `http://localhost:5173/` öffnen. `npm run build` prüft die Typen und erzeugt `frontend/dist/`. Die Anwendung sucht die gebaute Oberfläche in `CERTPILOT_FRONTEND_DIR`, sonst unter `/opt/certpilot/frontend` (Image) und zuletzt in `frontend/dist/`.

Die Tests nutzen SQLite und brauchen keine Datenbank. Die Migrationen zusätzlich gegen PostgreSQL prüfen (leere Testdatenbank):

```sh
CERTPILOT_TEST_DATABASE_URL=postgresql+psycopg://postgres:test@127.0.0.1:5432/postgres .venv/bin/pytest tests/test_migrations.py
```

Neue Tabelle oder Spalte:

1. Modell in `app/certpilot/db/models.py` ändern.
2. Neue Datei `app/certpilot/db/migrations/versions/000N_beschreibung.py` nach dem Muster der vorhandenen anlegen (`down_revision` = vorherige Nummer).
3. `pytest`: `test_migrations.py` schlägt fehl, solange Modelle und Migrationen nicht übereinstimmen, und zeigt die Abweichung an.
