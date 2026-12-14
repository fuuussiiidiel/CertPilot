# Installation und Update

Alle Befehle sind Einzeiler für den Docker-Host und kommen **ohne `sudo`**
aus. Sie funktionieren unverändert als `root` oder als Benutzer `certpilot`
(Mitglied der Gruppe `docker`). Wichtig ist nur, dass die Datenordner und die
`.env` am Ende dem Benutzer `certpilot` gehören, denn mit dessen Benutzer-ID
laufen die Container.

## Voraussetzungen

- Linux-Host mit Docker Engine und dem Compose-Plugin (`docker compose version` funktioniert).
- Ein Benutzer `certpilot` mit Heimatverzeichnis `/home/certpilot`, der Mitglied der Gruppe `docker` ist (Prüfen mit `id certpilot`). Das [Einrichtungsskript](#erstinstallation) legt ihn bei Bedarf an. Von Hand:

  ```sh
  useradd --create-home --home-dir /home/certpilot --shell /bin/bash --groups docker certpilot
  ```

  Hinweis: Mitglieder der Gruppe `docker` haben über Docker faktisch root-Rechte auf dem Host. Deshalb sollte dieser Benutzer nur für CertPilot verwendet werden.
- `git` auf dem Host (`apt install git`).
- Ausgehender Internetzugang des Hosts zu GitHub (Repository und lego-Download per HTTPS), Docker Hub (Images `python`, `node`, `postgres`), npm-Registry (`registry.npmjs.org`, Pakete der Oberfläche beim Image-Bau), zur ACME-API von Let's Encrypt (`acme-v02.api.letsencrypt.org`, Testumgebung `acme-staging-v02.api.letsencrypt.org`), zur API des DNS-Anbieters (z. B. `eu.api.ovh.com`) und DNS (Port 53, für die Prüfung, ob der TXT-Eintrag angekommen ist).
- Netzwerkzugang vom Host zu den Zielen: SSH-Port der Zielserver (meist 22) und der Port, auf dem CertPilot das ausgelieferte Zertifikat prüft (meist 443).

## Ablage auf dem Host

```
/home/certpilot/
├── app/                  Git-Checkout des Repositorys (Quelle für den Image-Bau)
├── docker-compose.yml    symbolischer Link auf app/docker-compose.yml
├── .env                  Konfiguration und Geheimnisse            (Rechte 600)
├── postgres/             Daten der PostgreSQL-Datenbank            (Rechte 700)
├── data/                 Arbeitsdaten, z. B. ACME-Konto            (Rechte 700)
├── certs/                Zertifikate und private Schlüssel         (Rechte 700)
├── logs/                 Protokolldateien                          (Rechte 750)
└── backups/              Sicherungen                               (Rechte 700)
```

Alles gehört dem Benutzer `certpilot`. App- und Datenbank-Container laufen
mit dessen Benutzer-ID (`PUID`/`PGID` in der `.env`), nicht als root. Dadurch
kann `certpilot` alle Dateien, auch die Datenbankdateien, selbst lesen und
sichern. Es gibt keine Docker-Volumes, nur Bind-Mounts in diese Unterordner.

## Zugriff auf das Repository

Das Repository ist öffentlich: <https://github.com/fuuussiiidiel/CertPilot>.
Klonen und Updates (`git pull`) laufen per HTTPS ohne Anmeldung.

Ältere Installationen haben noch per SSH mit einem Deploy-Key geklont. Das
funktioniert weiter. Wer auf HTTPS umstellen und den Deploy-Key auf GitHub
entfernen möchte:

```sh
git -C /home/certpilot/app remote set-url origin https://github.com/fuuussiiidiel/CertPilot.git
```

## Erstinstallation

Die Einrichtung übernimmt das Skript `docker/einrichten.sh`. Es fragt nur
das Nötigste ab, legt Benutzer, Ordner, `.env` und den Compose-Link an,
startet CertPilot und prüft am Ende alles. Es läuft als `root` und kann
gefahrlos mehrfach ausgeführt werden.

1. Repository nach `/home/certpilot/app` klonen:

   ```sh
   git clone https://github.com/fuuussiiidiel/CertPilot.git /home/certpilot/app
   ```

2. Einrichtungsskript starten:

   ```sh
   bash /home/certpilot/app/docker/einrichten.sh
   ```

   Das Skript fragt:

   | Frage | Vorgabe (Enter) |
   |---|---|
   | Benutzer `certpilot` anlegen bzw. zur Gruppe `docker` hinzufügen (nur falls nötig) | ja |
   | Von wo die Oberfläche erreichbar sein soll: LAN-IP des Hosts, alle Adressen (`0.0.0.0`) oder nur der Host selbst (`127.0.0.1`, z. B. hinter einem Reverse Proxy auf demselben Host) | LAN-IP |
   | Port der Oberfläche | `8443` |
   | Namen und IPs für das HTTPS-Zertifikat der Oberfläche | Hostname und LAN-IP |
   | Zeitzone | Zeitzone des Hosts |
   | Image bauen und starten | ja |
   | Ersten Administrator anlegen (Name, zweimal das Passwort mit mindestens 12 Zeichen) | `admin` |

   Passwort der Datenbank und Hauptschlüssel erzeugt das Skript zufällig. Den
   **Hauptschlüssel** zeigt es am Ende einmal an: sofort getrennt aufbewahren
   (z. B. im Passwortmanager), ohne ihn sind Sicherungen wertlos.

3. Am Ende steht eine Zusammenfassung. Bei `0 Fehler` unter der angezeigten
   Adresse anmelden, z. B. `https://certpilot.example.org:8443/`. Der Browser
   warnt beim ersten Mal vor dem selbstsignierten Zertifikat; wie man den
   Fingerprint prüft, steht in der [Bedienung](bedienung.md#https-und-die-zertifikatswarnung).
   Meldet das Skript Fehler, stehen unter jedem Fehler (`→`) der Grund und die
   Lösung. Danach das Skript einfach erneut starten.

Der Ordner `app/` gehört dem Benutzer, der geklont hat. Das ist so gewollt:
Er dient nur als Quelle für den Image-Bau, und derselbe Benutzer kann später
ohne Rechteprobleme `git pull` ausführen.

### Was das Einrichtungsskript prüft und behebt

| Prüfung | Behebt selbst |
|---|---|
| Docker und Compose-Plugin installiert, Docker-Dienst läuft | – (Hinweis mit Befehl) |
| Benutzer `certpilot` vorhanden, Mitglied der Gruppe `docker` | legt ihn an / fügt ihn hinzu (nach Rückfrage) |
| `/home/certpilot` gehört `certpilot`, nicht für alle lesbar | Eigentümer, Rechte 750 |
| `postgres/`, `data/`, `certs/`, `backups/` (700) und `logs/` (750) vorhanden, gehören samt Inhalt `certpilot` | legt sie an, korrigiert Eigentümer und Rechte (z. B. wenn Docker den Ordner als root angelegt hat) |
| `.env` vorhanden, gehört `certpilot`, Rechte 600 | legt sie mit den Fragen oben an, korrigiert Eigentümer und Rechte |
| `PUID`/`PGID` passen zu `id certpilot`, `CERTPILOT_HOME` stimmt | trägt die richtigen Werte ein |
| Alle Einträge aus `.env.example` vorhanden (z. B. nach einem Update mit neuen Einstellungen) | ergänzt fehlende mit der Vorgabe |
| `POSTGRES_PASSWORD` und `CERTPILOT_SECRET_KEY` gesetzt, Schlüssel mindestens 32 Zeichen | erzeugt sie zufällig, **aber nur solange die Datenbank noch leer ist**. Gibt es schon Daten, meldet es einen Fehler: dann den bisherigen Wert eintragen. |
| `CERTPILOT_BIND` ist eine Adresse dieses Hosts (sonst startet der Container nicht) | ändert sie nach Rückfrage auf die LAN-IP |
| `docker-compose.yml` ist ein Link auf `app/docker-compose.yml` | legt den Link an bzw. ersetzt eine kopierte Datei (die alte wird umbenannt) |
| CertPilot antwortet, alle Punkte der Statusseite sind grün, die Oberfläche ist unter `CERTPILOT_BIND:CERTPILOT_PORT` erreichbar, es gibt einen Benutzer | startet die Container (nach Korrekturen neu erzeugt), bietet an, den ersten Administrator anzulegen |

Geheimnisse in einer bestehenden `.env` überschreibt das Skript nie.

Optionen:

| Aufruf | Wirkung |
|---|---|
| `bash /home/certpilot/app/docker/einrichten.sh --pruefen` | Nur prüfen: ändert nichts, fragt nichts, startet nichts. Rückgabewert 1, wenn Fehler gefunden wurden. |
| `bash /home/certpilot/app/docker/einrichten.sh --ja` | Ohne Rückfragen, überall die Vorgabe (z. B. für die Automatisierung). Den ersten Benutzer legt es so nicht an. |
| `bash /home/certpilot/app/docker/einrichten.sh --ohne-start` | Alles vorbereiten, aber die Container nicht bauen und starten. |

### Manuelle Einrichtung (ohne Skript)

Dieselben Schritte von Hand, z. B. zum Nachvollziehen. Alle Befehle als `root`.

1. Repository klonen (wie oben).

2. Heimatverzeichnis absichern und Datenordner mit Eigentümer `certpilot` und passenden Rechten anlegen:

   ```sh
   chown certpilot:certpilot /home/certpilot && chmod 750 /home/certpilot && install -d -o certpilot -g certpilot -m 700 /home/certpilot/postgres /home/certpilot/data /home/certpilot/certs /home/certpilot/backups && install -d -o certpilot -g certpilot -m 750 /home/certpilot/logs
   ```

   Danach prüfen, dass alle Ordner `certpilot` gehören (`ls -l /home/certpilot`).
   Fehlt ein Ordner beim Start, legt Docker ihn als root an, und die
   Datenbank startet nicht.

3. `.env` aus der Vorlage erzeugen (Rechte 600):

   ```sh
   install -o certpilot -g certpilot -m 600 /home/certpilot/app/.env.example /home/certpilot/.env
   ```

4. Zufällige Geheimnisse und die eigene Benutzer-ID eintragen:

   ```sh
   sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|; s|^CERTPILOT_SECRET_KEY=.*|CERTPILOT_SECRET_KEY=$(openssl rand -hex 32)|; s|^PUID=.*|PUID=$(id -u certpilot)|; s|^PGID=.*|PGID=$(id -g certpilot)|" /home/certpilot/.env
   ```

   Erreichbarkeit aus dem LAN: IP des Hosts als `CERTPILOT_BIND` und Name sowie IP für das HTTPS-Zertifikat eintragen:

   ```sh
   sed -i "s|^CERTPILOT_BIND=.*|CERTPILOT_BIND=$(hostname -I | awk '{print $1}')|; s|^CERTPILOT_UI_HOSTNAMES=.*|CERTPILOT_UI_HOSTNAMES=$(hostname -f),$(hostname -I | awk '{print $1}')|" /home/certpilot/.env
   ```

   Weitere Einstellungen bei Bedarf anpassen:

   ```sh
   nano /home/certpilot/.env
   ```

5. Compose-Datei verlinken:

   ```sh
   ln -s app/docker-compose.yml /home/certpilot/docker-compose.yml
   ```

6. Bauen und starten:

   ```sh
   docker compose -f /home/certpilot/docker-compose.yml up -d --build
   ```

7. Prüfen: Nach ca. 30 Sekunden müssen beide Container `healthy` sein:

   ```sh
   docker compose -f /home/certpilot/docker-compose.yml ps
   ```

   Zusätzlich die Oberfläche über die Adresse aus `CERTPILOT_BIND` abfragen
   (bei `0.0.0.0` die `127.0.0.1`); es sollte `"status":"ok"` erscheinen.
   `-k` schaltet die Zertifikatsprüfung nur für diesen Test ab:

   ```sh
   curl -sk "https://$(grep ^CERTPILOT_BIND= /home/certpilot/.env | cut -d= -f2 | sed 's/^0\.0\.0\.0$/127.0.0.1/'):$(grep ^CERTPILOT_PORT= /home/certpilot/.env | cut -d= -f2)/health"
   ```

8. Ersten Benutzer für die Weboberfläche anlegen (fragt zweimal nach dem Passwort, mindestens 12 Zeichen):

   ```sh
   docker compose -f /home/certpilot/docker-compose.yml exec app certpilot benutzer-anlegen admin
   ```

## Update

```sh
git -C /home/certpilot/app pull && docker compose -f /home/certpilot/docker-compose.yml up -d --build
```

Vorher eine Sicherung anlegen (siehe unten) und den [Changelog](changelog.md)
lesen. Datenbank-Migrationen laufen beim Start des Containers automatisch
(im Log von `app`: „Datenbankschema ist aktuell.“).

Nach dem Update prüft dieser Befehl (als root) die Installation und ergänzt
neue Einträge in der `.env`. An Geheimnissen ändert er nichts:

```sh
bash /home/certpilot/app/docker/einrichten.sh --ja
```

Nur prüfen, ohne etwas zu ändern: `bash /home/certpilot/app/docker/einrichten.sh --pruefen`.

## Sicherung und Wiederherstellung

CertPilot sichert sich täglich selbst nach `/home/certpilot/backups/`. Was
eine Sicherung enthält, wie man sie einspielt, umzieht oder den ganzen Ordner
sichert: [Sicherung und Wiederherstellung](sicherung.md).

> **Wichtig:** Den Hauptschlüssel `CERTPILOT_SECRET_KEY` aus der `.env`
> getrennt aufbewahren (z. B. im Passwortmanager). Ohne ihn ist keine
> Sicherung brauchbar.

## Benutzer verwalten

Benutzer, Rollen und Zwei-Faktor-Anmeldung verwaltet ein Administrator in der
Oberfläche unter **Benutzer** (siehe [Bedienung](bedienung.md#benutzer-und-rollen)).
Die Kommandozeile ist für den Notfall gedacht, z. B. wenn kein Administrator
mehr hineinkommt.

Alle Benutzer mit Rolle und Zustand anzeigen:

```sh
docker compose -f /home/certpilot/docker-compose.yml exec app certpilot benutzer-liste
```

Benutzer anlegen (wird Administrator):

```sh
docker compose -f /home/certpilot/docker-compose.yml exec app certpilot benutzer-anlegen NAME
```

Passwort vergessen oder Konto nach zu vielen Fehlversuchen gesperrt: neues Passwort setzen. Das hebt die Sperre auf und beendet alle Sitzungen des Benutzers:

```sh
docker compose -f /home/certpilot/docker-compose.yml exec app certpilot passwort-setzen NAME
```

Handy mit der Authenticator-App verloren und keinen Wiederherstellungscode
mehr: Zwei-Faktor-Anmeldung entfernen. Danach meldet sich der Benutzer nur mit
Passwort an und richtet sie unter „Mein Konto“ neu ein:

```sh
docker compose -f /home/certpilot/docker-compose.yml exec app certpilot 2fa-zuruecksetzen NAME
```

## Fehlerbehebung

Erster Schritt bei jedem Problem mit der Installation: das Einrichtungsskript
prüfen lassen. Es zeigt zu jedem Fehler die Ursache und den passenden Befehl:

```sh
bash /home/certpilot/app/docker/einrichten.sh --pruefen
```

Kleine Fehler (Eigentümer, Rechte, `PUID`/`PGID`, fehlende Ordner oder
Einträge in der `.env`) behebt es ohne `--pruefen` selbst.

| Meldung auf der Statusseite | Ursache und Lösung |
|---|---|
| `docker compose up` meldet `container certpilot-db-1 is unhealthy`, im Log von `db` steht `mkdir: cannot create directory '/var/lib/postgresql': Permission denied` | Die Datenordner gehören nicht dem Benutzer `certpilot` (z. B. hat Docker einen fehlenden Ordner als root angelegt). `bash /home/certpilot/app/docker/einrichten.sh` korrigiert das und erzeugt die Container neu. Von Hand: `chown -R certpilot:certpilot /home/certpilot/postgres /home/certpilot/data /home/certpilot/certs /home/certpilot/logs /home/certpilot/backups /home/certpilot/.env && docker compose -f /home/certpilot/docker-compose.yml up -d --force-recreate` |
| `docker compose up` meldet `Cannot assign requested address` oder `bind: address already in use` | `CERTPILOT_BIND` ist keine Adresse dieses Hosts (z. B. nach einem IP-Wechsel) bzw. der Port ist belegt. `einrichten.sh` bietet an, die LAN-IP einzutragen; einen belegten Port zeigt `ss -ltnp \| grep 8443`, dann `CERTPILOT_PORT` in der `.env` ändern. |
| Ordner … gehört Benutzer-ID …, die App läuft als … | Wie oben: Eigentümer der Datenordner korrigieren; `PUID`/`PGID` in der `.env` müssen zu `id certpilot` passen. |
| Datenbank: Nicht erreichbar | DB-Container läuft nicht oder Passwort passt nicht. Status: `docker compose -f /home/certpilot/docker-compose.yml ps`, Log: `docker compose -f /home/certpilot/docker-compose.yml logs db`. Wurde `POSTGRES_PASSWORD` nach der ersten Initialisierung geändert, gilt weiter das alte Passwort. |
| Hauptschlüssel nicht gesetzt / zu kurz | `CERTPILOT_SECRET_KEY` in der `.env` setzen (bei neuer, leerer Datenbank erzeugt ihn `einrichten.sh`), dann neu starten: `docker compose -f /home/certpilot/docker-compose.yml up -d` |
| Ordner … existiert nicht / nicht beschreibbar | `bash /home/certpilot/app/docker/einrichten.sh` ausführen oder Schritt 2 der manuellen Einrichtung wiederholen; prüfen, ob `PUID`/`PGID` in der `.env` zu `id certpilot` passen. |
| Datenbankschema: Version …, erwartet … | Die Migration beim Start ist fehlgeschlagen. Log prüfen: `docker compose -f /home/certpilot/docker-compose.yml logs app`. Manuell anstoßen: `docker compose -f /home/certpilot/docker-compose.yml exec app certpilot migrate` |
| Anmeldung: „Zu viele Fehlversuche“ | Das Konto ist nach 5 Fehlversuchen für 15 Minuten gesperrt. Warten oder mit `certpilot passwort-setzen` ein neues Passwort setzen (siehe Benutzer verwalten). |
| Ordner … für alle Benutzer zugänglich | Rechte einschränken, z. B. `chmod 700 /home/certpilot/certs` |
| Testmail: „Keine Verbindung zu …“ | Port und Verschlüsselung prüfen (587 STARTTLS, 465 TLS, 25 ohne) und ob der Docker-Host den Mailserver erreicht. |
| Testmail: Zertifikat des Mailservers nicht vertrauenswürdig | Beim internen Mailserver mit selbst signiertem Zertifikat „Zertifikat des Mailservers prüfen“ ausschalten. |
| Ordner backups: /backups existiert nicht | Der Container wurde noch nicht mit dem neuen Ordner gestartet: `docker compose -f /home/certpilot/docker-compose.yml up -d`. Fehlt der Ordner auf dem Host: `install -d -o certpilot -g certpilot -m 700 /home/certpilot/backups` |
| ACME-Client (lego) nicht gefunden | Image neu bauen: `docker compose -f /home/certpilot/docker-compose.yml build --no-cache app` |

Log der App ansehen:

```sh
docker compose -f /home/certpilot/docker-compose.yml logs --tail 100 app
```
