# Sicherung und Wiederherstellung

Kurz: CertPilot sichert sich jeden Tag selbst nach `/home/certpilot/backups`.
Unter **Sicherung** in der Oberfläche lassen sich Sicherungen anlegen,
herunterladen und löschen. Eingespielt wird mit einem Befehl auf dem
Docker-Host, siehe [Sicherung von CertPilot einspielen](#sicherung-von-certpilot-einspielen).

Alles, was CertPilot braucht, liegt unter `/home/certpilot`. Sicherungen
landen in `/home/certpilot/backups/` und sollten von dort regelmäßig auf ein
anderes System kopiert werden.

> **Wichtig:** Zugangsdaten und private Schlüssel sind in der Datenbank mit dem
> Hauptschlüssel `CERTPILOT_SECRET_KEY` aus der `.env` verschlüsselt, ebenso
> die Dateien aus `data/` in der Sicherung (ACME-Kontoschlüssel, gelerntes
> Vertrauen der Ziele). Ohne ihn ist keine Sicherung mehr brauchbar. Den Hauptschlüssel deshalb zusätzlich
> getrennt aufbewahren (z. B. im Passwortmanager) und Sicherungen nur an einem
> geschützten Ort ablegen.

## Sicherung durch CertPilot (empfohlen)

CertPilot sichert die Datenbank jeden Tag selbst nach
`/home/certpilot/backups/certpilot-auto-DATUM-ZEIT.json.gz` und behält die
neuesten 14 (einstellbar unter **Einstellungen**). Unter **Sicherung** in der
Oberfläche lassen sich Sicherungen auch von Hand anlegen
(`certpilot-DATUM-ZEIT.json.gz`), herunterladen und löschen (nur
Administratoren). Von Hand angelegte Sicherungen löscht CertPilot nie selbst.
Entstehen zwei Sicherungen in derselben Sekunde, bekommt die zweite eine
laufende Nummer (`…-2.json.gz`); keine überschreibt die andere.

Gelesen wird die Datenbank in einem einzigen, nur lesenden Schnappschuss
(PostgreSQL: `REPEATABLE READ`). Läuft währenddessen eine Erneuerung oder
Verteilung, ist sie entweder ganz oder gar nicht in der Sicherung.

Auf der Kommandozeile:

```sh
docker compose -f /home/certpilot/docker-compose.yml exec app certpilot sicherung-erstellen
```

## Was in der Sicherung steckt

| Enthalten | Hinweis |
|---|---|
| Zertifikate mit allen Versionen | samt Kette und privatem Schlüssel (verschlüsselt) |
| Ziele und DNS-Zugänge | samt Zugangsdaten (verschlüsselt) |
| Zuweisungen mit Verlauf | alle Verteilungen und Prüfergebnisse |
| Benutzer | mit Rollen, Passwort-Hashes und Zwei-Faktor-Geheimnissen (verschlüsselt) |
| Einstellungen | auch E-Mail-Einstellungen (SMTP-Passwort verschlüsselt) und der SSH-Schlüssel von CertPilot (verschlüsselt) |
| Protokoll | alle Ereignisse |
| ACME-Konto | aus `data/lego/accounts`, samt privatem Kontoschlüssel (verschlüsselt) |
| Gelerntes Vertrauen der Ziele | die `known_hosts` (SSH-Server-Schlüssel) und `tls_fingerprints.json` (z. B. Zertifikat der Synology-NAS) aus `data/module/<art>/<nummer>/` (verschlüsselt) |

| Nicht enthalten | Warum |
|---|---|
| Hauptschlüssel und übrige `.env` | Gehört nicht neben die verschlüsselten Daten. Getrennt aufbewahren. |
| Angemeldete Sitzungen | Nach dem Einspielen meldet sich jeder neu an. |
| Zertifikatsordner unter `certs/` | Schreibt CertPilot beim Einspielen aus der Datenbank neu. |
| HTTPS-Zertifikat der Oberfläche, Sicherungen der Module für den Rücksprung | Werden bei Bedarf neu erzeugt. |

**Die Datei ansehen:** Sie ist mit gzip gepackt (`.json.gz`) und für CertPilot
gedacht, nicht zum Lesen. Wer hineinschauen möchte, auf dem Docker-Host:

```sh
zcat /home/certpilot/backups/DATEI.json.gz | python3 -m json.tool | less
```

Unter Windows öffnet z. B. 7-Zip die Datei; darin liegt eine JSON-Datei mit
einem Abschnitt je Tabelle (`tables`) und den Dateien aus `data/`
(`files_encrypted`, je Datei verschlüsselt). Geheime Werte und alle Dateien
stehen dort nur verschlüsselt (`v1:…`). Lesbar sind Tabellenwerte wie Namen,
Domains, Zertifikate (öffentlich), Protokoll und Passwort-Hashes. Sicherungen
deshalb trotzdem nur an geschützten Orten ablegen.

### Prüfsumme (seit 0.26.0, Format 3)

Jede Sicherung trägt eine Prüfsumme (HMAC-SHA256) über ihren ganzen Inhalt.
Der Schlüssel dafür wird aus dem Hauptschlüssel abgeleitet; ohne ihn lässt
sich keine passende Prüfsumme berechnen. Wurde die Datei nach dem Erstellen
verändert – etwa ein zusätzlicher Administrator in der Benutzertabelle –,
lehnt CertPilot sie beim Einspielen ab, bevor sich irgendetwas ändert.

Sicherungen aus 0.25.x und älter (Format 1 und 2) haben noch keine Prüfsumme.
Sie lassen sich weiter einspielen; der Befehl weist dann darauf hin, dass sich
eine Veränderung nicht feststellen lässt. Solche Dateien nur einspielen, wenn
sie sicher aus der eigenen Ablage stammen. **Nach dem Update auf 0.26.0 eine
neue Sicherung anlegen.**

### Sicherungen aus 0.21.0 und älter

Bis Version 0.21.0 (Format 1) standen die Dateien aus `data/` nur
Base64-kodiert in der Sicherung, darunter der **private Schlüssel des
ACME-Kontos**. Solche Sicherungen lassen sich weiter einspielen, damit eine
alte Sicherung im Notfall nicht wertlos ist; der Befehl weist dann darauf hin.

Nach dem Update auf 0.22.0:

1. Unter **Sicherung** eine neue Sicherung anlegen (Format 2).
2. Alte Sicherungen löschen, auch Kopien auf anderen Systemen.
3. Wer nicht ausschließen kann, dass eine alte Sicherung in fremde Hände
   gelangt ist: das ACME-Konto ist dann bekannt. Bei Let's Encrypt lässt sich
   damit nur im Namen des Kontos handeln (z. B. Zertifikate widerrufen), keine
   Zertifikate für fremde Domains ausstellen. Zur Sicherheit `data/lego/accounts`
   löschen; CertPilot legt bei der nächsten Ausstellung ein neues Konto an.

## Sicherung von CertPilot einspielen

Ersetzt **alle** Daten durch die Sicherung, auch Benutzer und Passwörter.
Vorher prüft CertPilot, ohne etwas zu ändern, ob die Prüfsumme stimmt, der
Hauptschlüssel passt und sich jeder verschlüsselte Wert und jede Datei der
Sicherung entschlüsseln lässt. Schlägt das fehl, bleibt alles, wie es war.

Danach legt CertPilot automatisch eine Sicherung des **aktuellen** Stands an
(`certpilot-vor-einspielen-DATUM-ZEIT.json.gz`). Gelingt das nicht (z. B.
Ordner voll), wird nichts eingespielt. Diese Sicherungen löscht CertPilot nie
selbst; nicht mehr gebrauchte unter **Sicherung** löschen.

1. Die Datei muss in `/home/certpilot/backups/` liegen. Sicherungen von
   CertPilot liegen schon dort. Eine heruntergeladene Datei dorthin kopieren
   (z. B. per `scp`) und dem Benutzer `certpilot` geben:

   ```sh
   chown certpilot:certpilot /home/certpilot/backups/*.json.gz && chmod 600 /home/certpilot/backups/*.json.gz
   ```

2. Vorhandene Sicherungen anzeigen:

   ```sh
   ls -l /home/certpilot/backups
   ```

3. Einspielen, `DATEI` durch den Dateinamen ersetzen (z. B.
   `certpilot-20260101-120000.json.gz`):

   ```sh
   docker compose -f /home/certpilot/docker-compose.yml stop app && docker compose -f /home/certpilot/docker-compose.yml run --rm app certpilot sicherung-einspielen DATEI; docker compose -f /home/certpilot/docker-compose.yml start app
   ```

Was dabei passiert:

1. Die Oberfläche wird gestoppt, damit währenddessen nichts geändert wird.
2. CertPilot zeigt Datum, Version und Inhalt der Sicherung (Anzahl
   Zertifikate, Ziele, Zuweisungen, Benutzer) und prüft, ob der Hauptschlüssel
   in der `.env` dazu passt und ob die Version die Sicherung kennt. Passt etwas
   nicht, bricht es ab, ohne etwas zu verändern.
3. Nach der Rückfrage „Fortfahren? (ja/nein)“ und `ja` sichert CertPilot den
   aktuellen Stand (siehe oben). Dann werden in **einer** Datenbank-Transaktion
   alle Tabellen gelöscht, neu angelegt, mit den Daten der Sicherung gefüllt
   und auf den neuesten Schemastand gebracht. Scheitert dabei ein Schritt,
   rollt PostgreSQL alles zurück: Die Datenbank ist dann wie vorher. Erst
   danach werden ACME-Konto und `known_hosts` zurückgeschrieben und die
   Zertifikatsordner unter `certs/` neu erzeugt.
4. Die Oberfläche startet wieder. Alle Benutzer melden sich neu an.

Eine Sicherung einer älteren CertPilot-Version lässt sich in eine neuere
einspielen, aber nicht umgekehrt. Zum gefahrlosen Ausprobieren direkt davor
unter **Sicherung** eine frische Sicherung anlegen und genau diese einspielen.

**Umzug auf einen neuen Host:** Dort das Repository klonen und das
Einrichtungsskript zunächst ohne Start ausführen
(`bash /home/certpilot/app/docker/einrichten.sh --ohne-start`, siehe
[Installation](installation.md#erstinstallation)). In der neuen `.env` den
erzeugten `CERTPILOT_SECRET_KEY` durch den bisherigen ersetzen, dann
`bash /home/certpilot/app/docker/einrichten.sh` starten (einen Benutzer muss
man nicht anlegen, die Benutzer kommen aus der Sicherung). Zum Schluss die
Sicherungsdatei wie in Schritt 1 nach `/home/certpilot/backups/` kopieren und
einspielen. Danach unter
**Ziele** bei SSH-Zielen einmal „Verbindung testen“, falls sich
Server-Schlüssel geändert haben.

## Vollständige Sicherung (kurz gestoppt, garantiert konsistent)

Sichert den ganzen Ordner einschließlich `.env` und Datenbankdateien:

```sh
docker compose -f /home/certpilot/docker-compose.yml stop && tar -czpf /home/certpilot/backups/certpilot-voll-$(date +%F).tar.gz --exclude=./backups -C /home/certpilot . ; docker compose -f /home/certpilot/docker-compose.yml start
```

## Wiederherstellung der vollständigen Sicherung

Der bisherige Datenbankordner wird dabei nach `postgres.alt` verschoben und
nicht gelöscht:

```sh
docker compose -f /home/certpilot/docker-compose.yml down && mv /home/certpilot/postgres /home/certpilot/postgres.alt && tar -xzpf /home/certpilot/backups/certpilot-voll-DATUM.tar.gz -C /home/certpilot && docker compose -f /home/certpilot/docker-compose.yml up -d --build
```

Auf einem neuen Host: Benutzer `certpilot` anlegen (siehe [Installation: Voraussetzungen](installation.md#voraussetzungen)),
Sicherungsdatei nach `/home/certpilot/backups/` kopieren, ohne den
`mv`- und `up`-Teil entpacken und dann das Einrichtungsskript ausführen:
`bash /home/certpilot/app/docker/einrichten.sh`. Es passt Eigentümer sowie
`PUID`/`PGID` an eine andere Benutzer-ID an und startet CertPilot.

## Datenbank mit pg_dump (Alternative)

```sh
docker compose -f /home/certpilot/docker-compose.yml exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > /home/certpilot/backups/certpilot-db-$(date +%F).dump
```

Einspielen:

```sh
docker compose -f /home/certpilot/docker-compose.yml exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < /home/certpilot/backups/certpilot-db-DATUM.dump
```

## Fehlerbehebung

| Meldung | Ursache und Lösung |
|---|---|
| Ordner backups: /backups existiert nicht | Der Container wurde noch nicht mit dem neuen Ordner gestartet: `docker compose -f /home/certpilot/docker-compose.yml up -d`. Fehlt der Ordner auf dem Host: `install -d -o certpilot -g certpilot -m 700 /home/certpilot/backups` |
| Einspielen: „Der Hauptschlüssel passt nicht zur Sicherung“ | In der `.env` steht ein anderer `CERTPILOT_SECRET_KEY` als bei der Sicherung. Den alten Hauptschlüssel eintragen, `docker compose -f /home/certpilot/docker-compose.yml up -d` und erneut einspielen. |
| Einspielen: „Die Prüfsumme der Sicherung stimmt nicht“ | Die Datei wurde nach dem Erstellen verändert oder ist beschädigt (z. B. unvollständig kopiert). Eine andere Sicherung nehmen. Bei Verdacht auf Manipulation: wer hatte Zugriff auf den Ablageort? |
| Einspielen: „Der aktuelle Stand konnte vorher nicht gesichert werden“ | `/home/certpilot/backups/` ist voll oder nicht beschreibbar. Platz schaffen bzw. Rechte prüfen (`certpilot`, 700) und erneut einspielen. |
| Einspielen: „Einspielen fehlgeschlagen, die Datenbank wurde zurückgesetzt“ | Ein Schritt ist mittendrin gescheitert; die Datenbank ist unverändert. Die Meldung nennt den Grund und die Vorab-Sicherung. |
| Einspielen: „Datei … nicht gefunden“ | Die Datei liegt nicht in `/home/certpilot/backups/` oder gehört nicht `certpilot` (Schritt 1). Nur den Dateinamen angeben, ohne Pfad. |
