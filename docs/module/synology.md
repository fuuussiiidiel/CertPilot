# Zielmodul: Synology DSM

Bringt ein Zertifikat über die Web-API von DSM auf eine Synology-NAS und hängt
dort die Dienste um, z. B. die DSM-Oberfläche, FTPS, WebDAV oder Einträge des
Reverse-Proxys. Danach prüft CertPilot die Zuordnung und per TLS, ob die NAS
das neue Zertifikat ausliefert.

Getestet mit **DSM 7.4**. CertPilot nutzt dieselben Aufrufe wie die
DSM-Oberfläche (Systemsteuerung → Sicherheit → Zertifikat). Nach größeren
DSM-Updates lohnt ein Trockenlauf.

## Wie CertPilot das Zertifikat tauscht

DSM kann ein vorhandenes Zertifikat nicht exportieren. Würde CertPilot es
einfach überschreiben, gäbe es keinen Weg zurück. Deshalb:

1. Das neue Zertifikat wird mit Kette als **neues** Zertifikat importiert, mit
   der Beschreibung `CertPilot: <Name> bis <Ablaufdatum> (<Fingerabdruck>)`,
   z. B. `CertPilot: *.example.org bis 2027-03-01 (A1B2C3D4)`. Die acht Zeichen
   am Ende sind der Anfang des SHA-256-Fingerabdrucks; so unterscheiden sich
   auch zwei Zertifikate mit gleichem Namen und Ablaufdatum (z. B. am selben
   Tag mit anderem Schlüsseltyp neu ausgestellt). Ältere CertPilot-Zertifikate
   ohne Fingerabdruck erkennt CertPilot weiter als eigene. Auf Wunsch wird es
   Standardzertifikat.
2. Die Dienste des bisherigen Zertifikats werden auf das neue umgehängt.
3. Bei der nächsten Erneuerung übernimmt das neue Zertifikat die Dienste vom
   vorherigen CertPilot-Zertifikat. Das direkt vorherige bleibt für einen
   Rücksprung liegen, ältere ohne Dienste löscht CertPilot.

Zertifikate, deren Beschreibung nicht mit `CertPilot: ` beginnt, löscht
CertPilot nie. Das ursprüngliche Zertifikat bleibt also auf der NAS, nur ohne
Dienste.

## Einrichtung auf der NAS

### 1. Eigenen Benutzer anlegen

Die Zertifikatsverwaltung von DSM steht nur Administratoren offen. Eine Rolle
„nur Zertifikate“ gibt es nicht. Deshalb ein eigener Benutzer nur für
CertPilot:

1. **Systemsteuerung → Benutzer und Gruppe → Erstellen**: Benutzer
   `certpilot`, langes Zufallspasswort (30 Zeichen oder mehr).
2. Gruppe **administrators**.
3. Freigegebene Ordner: überall **Kein Zugriff**. Anwendungen: alles außer
   DSM verweigern. CertPilot braucht nur die DSM-Anmeldung.
4. Zwei-Faktor-Authentifizierung für diesen Benutzer nicht einrichten (siehe
   unten).

### 2. Zugriff einschränken

- **Systemsteuerung → Sicherheit → Schutz**: Die automatische Blockierung
  aktiv lassen. Sie sperrt eine IP-Adresse nach mehreren falschen
  Anmeldungen. Sperrt sie aus Versehen CertPilot (Fehlercode 407), die
  Adresse des Docker-Hosts dort wieder freigeben.
- Wenn möglich, den HTTPS-Port der DSM-Oberfläche (Standard 5001) per
  Firewall nur aus dem Verwaltungsnetz erreichbar machen, zu dem auch der
  Docker-Host gehört.

**Zwei-Faktor-Authentifizierung:** CertPilot kann den Code selbst erzeugen,
wenn das TOTP-Geheimnis eingetragen ist (der Base32-Text, den DSM bei der
Einrichtung unter dem QR-Code anzeigt). Das Geheimnis liegt dann aber neben
dem Passwort in CertPilot und schützt kaum zusätzlich. Empfohlen ist ein
Benutzer ohne 2FA mit langem Passwort, auf den nur der Docker-Host zugreift.

### 3. Ziel in CertPilot anlegen

**Ziele → Ziel hinzufügen → Synology DSM**, Adresse der NAS (am einfachsten
die IP-Adresse, z. B. `192.0.2.10`), HTTPS-Port, Benutzer und Passwort
eintragen, dann **Verbindung testen**.

Beim ersten Test merkt sich CertPilot den SHA-256-Fingerprint des
Zertifikats, das die NAS gerade ausliefert (wie den Server-Schlüssel bei
SSH). Den Fingerprint vorher vergleichen, z. B. im Browser über das
Schloss-Symbol. Danach sendet CertPilot Benutzer und Passwort nur noch, wenn
die NAS
- ein bekanntes Zertifikat ausliefert (beim ersten Test gespeichert oder von
  CertPilot selbst verteilt), oder
- ein Zertifikat, das regulär gültig ist (vertrauenswürdige Kette, passender
  Name; nur wenn die NAS über ihren DNS-Namen eingetragen ist).

Der Verbindungstest listet alle Zertifikate der NAS mit Beschreibung,
Standard-Kennzeichen und den Diensten, die sie nutzen.

## Felder

### Ziel

| Feld | Bedeutung |
|---|---|
| NAS | DNS-Name oder IP-Adresse |
| HTTPS-Port | Port der DSM-Oberfläche, Standard 5001 |
| Benutzer, Passwort | der eigene Benutzer aus Schritt 1 |
| TOTP-Geheimnis | nur bei Zwei-Faktor-Authentifizierung, sonst leer |

### Zuweisung

| Feld | Standard | Bedeutung |
|---|---|---|
| Bisheriges Zertifikat | leer | Beschreibung des Zertifikats, dessen Dienste das neue übernimmt. Leer: das aktuelle Standardzertifikat. |
| Nur diese Dienste | leer | Kommagetrennt, so wie die Dienste in DSM (oder im Verbindungstest) heißen, z. B. `DSM Desktop Service, WebDAV`. Leer: alle Dienste des bisherigen Zertifikats. |
| Als Standardzertifikat festlegen | an | DSM nutzt das Standardzertifikat für neue Dienste. |
| Per TLS prüfen | an | Nach dem Verteilen prüfen, ob die NAS das neue Zertifikat ausliefert. |
| Prüfen: Protokoll | Automatisch nach Port | Nur für Sonderfälle, z. B. den Mailserver der NAS per STARTTLS (Port 25 oder 587). |
| Prüfen: Adresse, Port, Servername | leer, 0 | Leer bzw. 0: Adresse und HTTPS-Port der NAS. Servername nur nötig, wenn die NAS unter mehreren Namen verschiedene Zertifikate ausliefert. |

**Beispiele**

- *Ein Zertifikat für alles:* Felder leer lassen, „Als Standardzertifikat“ an.
  Das neue Zertifikat übernimmt alle Dienste des bisherigen
  Standardzertifikats und wird selbst Standard.
- *Nur die DSM-Oberfläche:* „Nur diese Dienste“ = `DSM Desktop Service`,
  „Als Standardzertifikat“ aus.
- *Ein zweites Zertifikat für einen Reverse-Proxy-Eintrag:* zweite Zuweisung
  mit dem anderen Zertifikat, „Bisheriges Zertifikat“ = dessen Beschreibung
  auf der NAS, „Nur diese Dienste“ = Name des Eintrags, „Als
  Standardzertifikat“ aus.

Bei der ersten Verteilung zieht CertPilot die gewählten Dienste vom
bisherigen Zertifikat ab, danach immer vom vorherigen CertPilot-Zertifikat.
Ist „Als Standardzertifikat“ aus und „Bisheriges Zertifikat“ leer, schaut
CertPilot bei jeder Verteilung auch beim Standardzertifikat nach und holt
passende Dienste, die dort (wieder) hängen.

## Ablauf

| Schritt | Was passiert |
|---|---|
| Trockenlauf | Anmeldung, Liste lesen, anzeigen, welche Dienste umgehängt würden. Ändert nichts. |
| Verteilen | Import als neues Zertifikat (Kette inklusive), Dienste umhängen, ältere CertPilot-Zertifikate ohne Dienste löschen. DSM startet seinen Webserver dabei selbst neu, wenn nötig. |
| Prüfen | Die gewählten Dienste hängen am neuen Zertifikat, es ist (falls gewünscht) Standard, die NAS liefert es per TLS aus. CertPilot fragt bis zu 30 Sekunden lang nach, weil DSM nach dem Umhängen einen Moment braucht. |
| Rücksprung | Dienste zurück auf das vorherige Zertifikat, vorheriges Standardzertifikat wiederherstellen, neues Zertifikat löschen. Arbeitet alle Schritte ab, auch wenn einer fehlschlägt. |
| Zuweisung löschen | Ungenutzte CertPilot-Zertifikate auf Wunsch entfernen. Was noch einen Dienst hat oder Standard ist, bleibt. |

## Fehlersuche

| Meldung | Ursache und Lösung |
|---|---|
| Benutzername oder Passwort falsch (400) | Zugangsdaten prüfen. Im Browser mit dem Benutzer anmelden. |
| keine Berechtigung (402 oder 105) | Der Benutzer ist nicht in der Gruppe „administrators“. |
| verlangt einen Code der Zwei-Faktor-Authentifizierung (403) | Für den Benutzer ist 2FA eingerichtet: TOTP-Geheimnis eintragen oder 2FA abschalten. |
| IP-Adresse gesperrt (407) | Die automatische Blockierung hat den Docker-Host gesperrt: unter Systemsteuerung → Sicherheit → Schutz freigeben, dann Passwort prüfen. |
| Zertifikat … noch unbekannt | Zuerst beim Ziel „Verbindung testen“. |
| Sitzung ungültig (119), abgelaufen (106) oder durch doppelte Anmeldung beendet (107) | DSM verwirft gelegentlich eine Sitzung, auch eine gerade vergebene. CertPilot meldet sich dann von selbst einmal neu an und wiederholt die Anfrage. Erscheint die Meldung trotzdem, hat DSM auch die zweite Sitzung verworfen: später erneut prüfen. Tritt das häufig auf, unter Systemsteuerung → Sicherheit prüfen, ob die IP-Prüfung oder ein Sitzungslimit für den Benutzer greift. |
| Zertifikat … hat sich geändert | Die NAS liefert ein Zertifikat aus, das CertPilot nicht kennt und das nicht regulär gültig ist. Wurde es absichtlich außerhalb von CertPilot getauscht: die in der Meldung genannte Datei `tls_fingerprints.json` auf dem Docker-Host löschen und erneut „Verbindung testen“. |
| lehnt die Verbindung ab | Port prüfen: Systemsteuerung → Anmeldeportal → DSM → HTTPS-Port. |
| Name lässt sich nicht auflösen | Der Container kennt den DNS-Namen nicht (z. B. nur im lokalen DNS). Die IP-Adresse der NAS eintragen. |
| Das neue Zertifikat hat keinen Dienst | Weder „Bisheriges Zertifikat“ noch „Nur diese Dienste“ haben etwas getroffen. Die Namen aus dem Verbindungstest übernehmen. CertPilot springt automatisch zurück. |
| … nutzt noch „…“ (bei der Prüfung) | Ein Dienst hängt noch am alten Zertifikat, z. B. weil er von Hand zurückgestellt wurde. Erneut verteilen. |
| Standardzertifikat nicht zurückgesetzt | Beim Rücksprung: in DSM unter Systemsteuerung → Sicherheit → Zertifikat das alte Zertifikat von Hand als Standard festlegen. |
