# Zertifikate

Unter **Zertifikate** verwaltet CertPilot alle Zertifikate an einer Stelle:
solche, die es selbst bei Let's Encrypt holt und automatisch erneuert, und
importierte (z. B. gekaufte oder von einer internen CA).

## Voraussetzungen für Let's Encrypt

1. Unter **Einstellungen** ist eine E-Mail-Adresse eingetragen.
2. Unter **DNS-Zugänge** gibt es einen Zugang zu dem DNS-Anbieter, bei dem die
   Domains liegen, und **Verbindung testen** ist grün
   (Anleitungen: [OVHcloud](dns/ovh.md), [IONOS](dns/ionos.md),
   [AutoDNS](dns/autodns.md)).

CertPilot weist Let's Encrypt über einen kurzzeitigen DNS-Eintrag
(`_acme-challenge.<domain>`, Typ TXT) nach, dass die Domain dir gehört
(ACME-Prüfung **DNS-01**). Deshalb funktionieren auch Wildcard-Zertifikate,
und der Docker-Host muss aus dem Internet nicht erreichbar sein. Er braucht
nur ausgehenden Zugriff auf Let's Encrypt, die API des DNS-Anbieters und auf
DNS (Port 53).

## Zertifikat anlegen

**Zertifikate → Zertifikat anlegen**:

| Feld | Bedeutung |
|---|---|
| Name | Frei wählbar, z. B. `Wildcard example.org`. Erscheint in Listen, im Protokoll und bei Zuweisungen. |
| Domains | Eine pro Zeile. `*.example.org` gilt für alle direkten Subdomains (`www.example.org`, `mail.example.org`), aber **nicht** für `example.org` selbst und nicht für `a.b.example.org`. Für die Hauptdomain diese zusätzlich eintragen. |
| DNS-Zugang | Der Zugang, der **alle** eingetragenen Domains verwaltet. |
| Schlüsseltyp | Standard ECDSA P-256. Für ältere Geräte, die nur RSA verstehen, RSA 2048 wählen. |
| Automatisch erneuern | An: CertPilot erneuert selbstständig (siehe unten). |
| Gleich nach dem Speichern ausstellen | Startet die erste Ausstellung sofort. |

Die Ausstellung läuft im Hintergrund und dauert meist **ein bis drei
Minuten**, weil die DNS-Änderung erst bei allen Nameservern des Anbieters
angekommen sein muss. Die Seite aktualisiert sich währenddessen von selbst.

**Beispiel für zwei Domains mit eigenem Zertifikat** (empfohlen, so bleiben
die Domains unabhängig voneinander):

- Zertifikat `Wildcard example.com` mit `*.example.com` und `example.com`
- Zertifikat `Wildcard example.org` mit `*.example.org` und `example.org`

Beide dürfen denselben DNS-Zugang nutzen, wenn beide Domains im selben Konto
des Anbieters liegen. Ein gemeinsames Zertifikat für beide Domains ist auch
möglich (alle vier Namen in ein Zertifikat). Dann sieht aber jeder Besucher
der einen Domain im Zertifikat auch die andere.

## Testumgebung und Produktion

Solange unter **Einstellungen** die **Testumgebung** gewählt ist, stellt
Let's Encrypt Testzertifikate aus. CertPilot kennzeichnet sie mit
<span>„Test“</span>. Browser vertrauen ihnen nicht, aber man sieht, dass alles
funktioniert, ohne die strengen Limits der Produktion zu riskieren.

Nach dem Umstellen auf **Produktion** stellt CertPilot alle automatisch
erneuerten Zertifikate beim nächsten Planerlauf (spätestens nach einer
Stunde) neu aus, weil ihre aktuelle Version noch aus der Testumgebung stammt.
Schneller geht es mit **Jetzt erneuern** auf der Seite des Zertifikats.

## Automatische Erneuerung

Der Planer prüft **stündlich** (erstmals zwei Minuten nach dem Start), ob ein
Zertifikat neu ausgestellt werden muss. Gründe:

- es gibt noch keine Version,
- die Restlaufzeit ist kleiner als der Wert unter **Einstellungen → Erneuern ab … Tagen vor Ablauf** (Standard 30),
- die Domains wurden geändert,
- die Let's-Encrypt-Umgebung wurde gewechselt.

Schlägt eine automatische Erneuerung fehl, versucht CertPilot es frühestens
nach **6 Stunden** erneut. So erzeugt ein dauerhafter Fehler keine
Anfragen-Flut bei Let's Encrypt. Der Fehler steht beim Zertifikat, auf der
Übersicht und im Protokoll. Mit **Jetzt erneuern** startet man jederzeit
sofort einen neuen Versuch.

Importierte Zertifikate werden nicht erneuert. Für sie lädt man über **Neue
Version importieren** das verlängerte Zertifikat hoch.

## Importieren

**Zertifikate → Importieren**. Möglich sind:

- **Zertifikat + privater Schlüssel**, jeweils als PEM oder DER. Die
  Zertifikatsdatei darf die Zwischenzertifikate schon enthalten (Fullchain).
  Sonst können sie als eigene Datei mitgegeben werden.
- **PFX/P12-Datei** mit Passwort.

Ein passwortgeschützter Schlüssel braucht das Passwort im Feld **Passwort**.
Das Passwort wird nur zum Einlesen verwendet und nicht gespeichert. CertPilot
prüft, ob Schlüssel und Zertifikat zusammenpassen.

## Versionen, Ablage und Herunterladen

Jede Ausstellung und jeder Import ergibt eine neue **Version**. Ältere
Versionen bleiben erhalten (Liste „Versionen“ auf der Seite des Zertifikats).
Verteilt wird immer die neueste.

Gespeichert wird zweifach:

- in der **Datenbank**, der private Schlüssel dort nur verschlüsselt (mit dem `CERTPILOT_SECRET_KEY`);
- als **Dateien** auf dem Docker-Host unter `/home/certpilot/certs/<ordner>/`:

  ```
  certs/wildcard-example-com/
    20261212-201500-v1/   cert.pem  chain.pem  fullchain.pem  privkey.pem
    20270210-031200-v2/   …
    aktuell -> 20270210-031200-v2
  ```

  Ordner und Dateien sind nur für den Benutzer `certpilot` lesbar (700/600).
  `aktuell` zeigt immer auf die neueste Version.

**Herunterladen:** Auf der Seite des Zertifikats ein Format wählen
(PEM-Varianten, PKCS#12/PFX, DER). Für PKCS#12 ist ein Passwort nötig. Die
Datei enthält den **privaten Schlüssel**. Jeder Download steht im Protokoll.

## Löschen

**Zertifikat löschen** entfernt das Zertifikat mit allen Versionen aus der
Datenbank und den Ordner unter `certs/`. Das lässt sich nicht rückgängig
machen (außer über eine Sicherung). Ein DNS-Zugang, den noch ein Zertifikat
verwendet, lässt sich nicht löschen.

## Ablage von lego

lego ist das Programm, mit dem CertPilot die Zertifikate holt. Seine Daten
liegen unter `/home/certpilot/data/lego/`:

- `accounts/`: das Let's-Encrypt-Konto (je Umgebung und E-Mail-Adresse). Wird beim ersten Mal automatisch angelegt.
- `zertifikate/<nr>/`: Arbeitsordner je Zertifikat.

Die vollständige Ausgabe jedes lego-Laufs steht unter
`/home/certpilot/logs/lego/<ordner>-<zeit>.log`. lego schreibt schon während
des Laufs hinein; den Fortschritt einer laufenden Ausstellung zeigt:

```sh
tail -f $(ls -t /home/certpilot/logs/lego/*.log | head -1)
```

## Ausstellung dauert lange oder bricht mit Zeitlimit ab

So läuft die DNS-Prüfung ab:

1. CertPilot legt über die API des DNS-Anbieters den TXT-Eintrag `_acme-challenge.<domain>` an. Bei einem Wildcard-Zertifikat für `example.org` und `*.example.org` sind es **zwei Einträge mit demselben Namen**. Das ist richtig so, Let's Encrypt verlangt je Name einen Nachweis.
2. lego ermittelt über die DNS-Server des Systems, welche Nameserver für die Domain zuständig sind, und fragt dort so lange nach, bis der Eintrag zu sehen ist.
3. Erst dann bittet lego Let's Encrypt um die Prüfung. Danach werden die Einträge wieder gelöscht.

Schritt 2 wartet je nach Anbieter höchstens 10 bis 15 Minuten (IONOS: 15),
danach bricht CertPilot mit `propagation: time limit exceeded` ab.
Die Einträge bitte nicht von Hand löschen, solange die Ausstellung läuft.

**Häufigste Ursache: Split-DNS.** Führt das interne DNS (z. B. die
Domänencontroller von Active Directory) dieselbe Domain wie der öffentliche
DNS-Anbieter, liefert Schritt 2 die internen Server als zuständig. Dort kommt
der TXT-Eintrag nie an. Erkennbar auf dem Docker-Host:

```sh
dig +short NS example.org
```

Erscheinen interne Namen (z. B. `dc1.firma.local.`) statt der Nameserver des
Anbieters, unter **Einstellungen → DNS-Server für die Prüfung** öffentliche
DNS-Server eintragen, z. B. `1.1.1.1, 8.8.8.8`, und erneut ausstellen. Das
gleiche hilft, wenn der interne DNS-Server keine Anfragen nach außen
weiterleitet. Ist DNS nach außen (Port 53) komplett gesperrt, muss die
Firewall Anfragen vom Docker-Host zu diesen Servern und zu den Nameservern
des Anbieters erlauben.

## Fehlerbehebung

Bei einem Fehler zeigt die Seite des Zertifikats das Ende der lego-Ausgabe.
Die ganze Ausgabe steht in der dort genannten Log-Datei. Anzeigen auf dem
Docker-Host:

```sh
ls -t /home/certpilot/logs/lego/ | head -3
```

| Meldung (Auszug) | Ursache und Lösung |
|---|---|
| `keine E-Mail-Adresse für Let's Encrypt` | Unter **Einstellungen** eintragen. |
| `kein DNS-Zugang ausgewählt` | Beim Zertifikat einen DNS-Zugang wählen. |
| `403` / `This call has not been granted` (OVH) | Dem OVH-Token fehlen Rechte. Nötig sind `POST` und `DELETE` auf `/domain/zone/*` ([OVH-Anleitung](dns/ovh.md)). |
| `401` / `invalid credentials` | Zugangsdaten falsch oder abgelaufen. DNS-Zugang bearbeiten, **Verbindung testen**. |
| `could not find zone` / `zone not found` | Die Domain liegt nicht im Konto dieses DNS-Zugangs (Tippfehler? anderes Konto?). |
| `propagation: time limit exceeded` | Der TXT-Eintrag war bis zum Zeitlimit auf den zuständigen Nameservern nicht zu sehen. Meist Split-DNS oder gesperrtes DNS nach außen, siehe [Ausstellung dauert lange](#ausstellung-dauert-lange-oder-bricht-mit-zeitlimit-ab). Selten vorübergehend beim Anbieter. |
| `Incorrect TXT record` / `unauthorized` | Let's Encrypt hat einen anderen TXT-Wert gesehen, oft weil die Domain an einen anderen DNS-Anbieter delegiert ist (Nameserver prüfen). |
| `rateLimited` / `too many certificates` | Limit von Let's Encrypt erreicht (z. B. 5 identische Zertifikate pro Woche in der Produktion). Warten, zum Ausprobieren die Testumgebung nutzen. |
| `no such host` / `dial tcp … i/o timeout` beim Abruf von `acme-v02.api.letsencrypt.org` | Der Container erreicht das Internet oder seinen DNS-Server nicht. Auf dem Host prüfen: `docker compose -f /home/certpilot/docker-compose.yml exec app python -c "import socket; print(socket.gethostbyname('acme-v02.api.letsencrypt.org'))"` |
| `lego wurde nicht gefunden` | Image beschädigt; neu bauen: `docker compose -f /home/certpilot/docker-compose.yml build --no-cache app` |
| `Die PFX-Datei ist nicht lesbar oder das Passwort ist falsch` | Beim Import: Passwort prüfen. Sehr alte PFX-Dateien (RC2-Verschlüsselung) vorher mit OpenSSL umwandeln. |
| `Der private Schlüssel passt zu keinem der Zertifikate` | Beim Import: falsche Schlüsseldatei erwischt. |
