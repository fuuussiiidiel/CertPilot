# Bedienung der Weboberfläche

Die Oberfläche ist **ausschließlich per HTTPS** erreichbar, unter der Adresse,
die in der `.env` mit `CERTPILOT_BIND` und `CERTPILOT_PORT` festgelegt ist
(Standard: `https://127.0.0.1:8443/`, also nur auf dem Docker-Host selbst).
Einen HTTP-Zugang gibt es nicht.

> Stand Version 0.8.0: Anmeldung, Übersicht mit „Erste Schritte“, Zertifikate,
> Zuweisungen und Verteilung, Ziele, DNS-Zugänge, Protokoll, Einstellungen,
> Hilfe, Module, Mein Konto und Über CertPilot.

## Aufbau

Links steht die Navigation in drei Gruppen: **Übersicht** (Übersicht,
Zertifikate, Protokoll), **Verwaltung** (Ziele, DNS-Zugänge, Einstellungen,
Module) und **Unterstützung** (Hilfe). Die Zahl neben „Zertifikate“ zählt
Zertifikate mit Fehler oder kurz vor Ablauf und fehlgeschlagene Verteilungen.
Mit dem Symbol oben links lässt sich die Navigation einklappen, auf dem
Handy öffnet es sie.

Unten links öffnet ein Klick auf den Benutzernamen das Benutzermenü:

- **Mein Konto:** Benutzername und Passwort ändern.
- **Über CertPilot:** Version, Urheberrecht, alle verwendeten
  Open-Source-Bausteine mit Version und Lizenz und die Module dieser Installation.
- **Darstellung:** Hell, Dunkel oder wie im System eingestellt (wird im Browser gespeichert).
- **Abmelden.**

## Anmelden

Alle Seiten außer `/health` verlangen eine Anmeldung. Den ersten Benutzer legt
man auf dem Docker-Host an (siehe [Installation, Schritt 8](installation.md#erstinstallation)).
Solange es noch keinen Benutzer gibt, zeigt die Anmeldeseite den passenden Befehl an.

- Ist für das Konto die **Zwei-Faktor-Anmeldung** eingerichtet, fragt CertPilot nach dem Passwort einen Code aus der Authenticator-App ab. Ohne Handy geht einer der Wiederherstellungscodes.
- Nach **5 Fehlversuchen** (Passwort oder Code) wird das Konto für **15 Minuten** gesperrt.
- Unabhängig vom Konto sind je Absender-Adresse höchstens **10 Anmeldeversuche pro Minute** möglich, und höchstens 4 Passwortprüfungen laufen gleichzeitig. Darüber antwortet CertPilot mit „Zu viele Anmeldeversuche“ (HTTP 429); nach einer Minute geht es wieder. Das bremst Passwortraten über viele Benutzernamen und schützt den Server vor Überlast (die Passwortprüfung mit Argon2 braucht absichtlich viel Speicher).
- Eine Anmeldung bleibt `CERTPILOT_SESSION_HOURS` Stunden gültig (Standard 12), danach muss man sich neu anmelden.
- **Abmelden** (Benutzermenü unten links) beendet die Sitzung sofort.
- Das Anmelde-Cookie wird nur über HTTPS gesendet und ist für JavaScript unsichtbar.

## HTTPS und die Zertifikatswarnung

Beim ersten Start erzeugt CertPilot ein **selbstsigniertes Zertifikat** für die
Oberfläche. Der Browser warnt deshalb beim ersten Aufruf („Verbindung ist nicht
privat“ o. Ä.). So prüfst du, dass du wirklich mit deinem CertPilot sprichst:

1. Fingerprint auf dem Docker-Host anzeigen:

   ```sh
   docker compose -f /home/certpilot/docker-compose.yml logs app | grep -A4 'HTTPS-Zertifikat'
   ```

2. Im Browser das Zertifikat anzeigen (Schloss- bzw. Warnsymbol in der Adressleiste → Zertifikat) und den **SHA-256-Fingerabdruck** vergleichen.
3. Stimmt er überein, die Ausnahme bestätigen. Nach der Anmeldung steht der Fingerprint auch auf der Übersicht.

Damit die Warnung nicht zusätzlich über einen falschen Namen klagt, sollten in
der `.env` unter `CERTPILOT_UI_HOSTNAMES` alle Namen und IP-Adressen stehen,
unter denen du die Oberfläche aufrufst. Nach einer Änderung erzeugt CertPilot
beim nächsten Start automatisch ein neues Zertifikat.

Das selbstsignierte Zertifikat ist 825 Tage gültig und wird 30 Tage vor Ablauf
automatisch erneuert (beim nächsten Start). Es liegt unter
`/home/certpilot/data/tls/` (`ui.crt`, `ui.key`). Ein eigenes Zertifikat kann
man dort ablegen (gleiche Dateinamen, PEM, Rechte 600, Eigentümer `certpilot`);
CertPilot verändert es dann nie. Später kann CertPilot hier auch eines seiner
eigenen, von Let's Encrypt ausgestellten Zertifikate verwenden.

## Erste Einrichtung

Die Übersicht zeigt unter **Erste Schritte**, was noch fehlt. Die Reihenfolge:

1. **Einstellungen:** E-Mail-Adresse für Let's Encrypt eintragen. Für die ersten Versuche die **Testumgebung** eingestellt lassen.
2. **DNS-Zugänge → DNS-Zugang hinzufügen:** Modul des DNS-Anbieters wählen (z. B. OVHcloud). Oben im Formular führt **Anleitung öffnen** zur Schritt-für-Schritt-Anleitung, wie man die Zugangsdaten erzeugt. Felder ausfüllen, **Speichern**, dann **Verbindung testen**.
3. **Zertifikate → Zertifikat anlegen:** Domains eintragen, DNS-Zugang wählen, speichern. CertPilot holt das Zertifikat im Hintergrund (siehe [Zertifikate](zertifikate.md)).
4. **Ziele → Ziel hinzufügen:** Systeme eintragen, die Zertifikate bekommen.
5. **Zuweisen:** welches Zertifikat wohin geht. Folgt.

Die Liste verschwindet, sobald alles erledigt ist.

## Übersicht

Unter **Zertifikate** zeigt die Startseite alle Zertifikate mit Restlaufzeit,
die mit Fehlern und die bald ablaufenden zuerst.

### Systemstatus

Unter **Systemstatus** zeigt die Startseite, ob alle Grundvoraussetzungen erfüllt sind:

| Prüfung | Bedeutung |
|---|---|
| Datenbank | Die App erreicht den PostgreSQL-Container. |
| Datenbankschema | Die Datenbank steht auf der Schema-Version, die diese CertPilot-Version erwartet. |
| ACME-Client (lego) | Das Programm lego ist im Container vorhanden. |
| Hauptschlüssel | `CERTPILOT_SECRET_KEY` ist in der `.env` gesetzt (mindestens 32 Zeichen). |
| HTTPS-Zertifikat | Zertifikat der Oberfläche: Art, Ablaufdatum, Namen und SHA-256-Fingerprint. |
| Ordner data / certs / logs | Die Ordner existieren, gehören dem Benutzer, unter dem die App läuft (`PUID`), sind beschreibbar und nicht für alle Benutzer lesbar. |

Schlägt eine Prüfung fehl, steht der Grund in der Spalte „Details“. Hilfe
dazu: [Installation – Fehlerbehebung](installation.md#fehlerbehebung).

Ohne Anmeldung antwortet `/health` nur mit `{"status": "ok"}` (HTTP 200)
oder `{"status": "fehler"}` (HTTP 503), ohne Einzelheiten. Docker nutzt das
für den Container-Status „healthy“/„unhealthy“. Das Ergebnis wird 15 Sekunden
zwischengespeichert. Welche Prüfung fehlschlägt, steht angemeldet auf der
Übersicht oder auf dem Docker-Host:

```sh
docker compose -f /home/certpilot/docker-compose.yml exec app python -c "from certpilot.core import status; [print(c.ok, c.name, c.detail) for c in status.run_default_checks()]"
```

## Zertifikate

Liste aller Zertifikate mit Domains, Herkunft (Let's Encrypt oder Import),
Ablaufdatum und Restlaufzeit:

| Kennzeichen | Bedeutung |
|---|---|
| grün | mehr als 30 Tage gültig |
| gelb | höchstens 30 Tage |
| rot | höchstens 14 Tage oder abgelaufen |
| „Test“ | aus der Let's-Encrypt-Testumgebung, Browser vertrauen ihm nicht |

Anlegen, ausstellen, importieren, herunterladen und Fehlerbehebung:
[Zertifikate](zertifikate.md).

## Zuweisungen

Eine Zuweisung legt fest: **dieses Zertifikat** geht an **dieses Ziel**, in
diesem Format und an diesen Ort. Ein Zertifikat kann an beliebig viele Ziele
gehen, ein Ziel kann beliebig viele Zertifikate bekommen.

**Anlegen:** Zertifikat öffnen → **Zuweisung hinzufügen** → Ziel wählen →
Felder ausfüllen (sie hängen vom Zielmodul ab) → **Speichern**.

| Schaltfläche / Feld | Bedeutung |
|---|---|
| Trockenlauf | Prüft, ob die Verteilung klappen würde, ohne etwas zu verändern |
| Jetzt prüfen | Schaut nach, ob das Ziel noch die verteilte Version ausliefert, ohne etwas zu verändern |
| Jetzt verteilen | Verteilt die neueste Version sofort |
| Automatisch verteilen | An: jede neue Version (z. B. nach einer Erneuerung) wird sofort verteilt. Schlägt eine Verteilung fehl, versucht der Planer es stündlich erneut. |

Jede Verteilung wird **geprüft** (bei Webservern: liefert der Dienst das neue
Zertifikat aus?). Schlägt etwas fehl, stellt CertPilot den vorherigen Stand
wieder her, sofern das Modul das kann. Der **Verlauf** auf der Seite der
Zuweisung zeigt jede Verteilung mit Einzelschritten. Die Zuweisungen eines
Ziels stehen auch auf der Seite des Ziels.

**Regelmäßige Prüfung:** Auch nach der Verteilung prüft CertPilot jede
Zuweisung im eingestellten Abstand (Standard: täglich, siehe
[Einstellungen](#einstellungen)) mit derselben Prüfung wie nach einer
Verteilung: Dateien vergleichen, Zuordnung auf dem Gerät, TLS-Abfrage. So
fällt auf, wenn ein Dienst nach einem Neustart oder einer Wiederherstellung
wieder ein altes Zertifikat ausliefert oder jemand es von Hand getauscht hat.
Geprüft werden nur Zuweisungen, deren letzte Verteilung geklappt hat und die
die aktuelle Version haben. Schlägt die Prüfung fehl, zeigt die Zuweisung
„Prüfung fehlgeschlagen“, es gibt eine Mail wie bei Fehlern (höchstens eine je
Tag, dazu eine Entwarnung) und auf Wunsch eine automatische Neuverteilung.
Ergebnis und Einzelschritte der letzten Prüfung stehen auf der Seite der
Zuweisung.

**Zielordner:** SSH-Ziele legen einen fehlenden Zielordner beim Verteilen
selbst an. Auf dem Server muss nur einmal der Grundordner (z. B.
`/etc/ssl/certpilot`) für den Benutzer von CertPilot beschreibbar sein.

**Löschen** einer Zuweisung, eines Ziels (mit allen seinen Zuweisungen) oder
eines Zertifikats (mit Versionen und Zuweisungen): CertPilot fragt, ob die
Dateien auf den Zielen mit gelöscht werden sollen.

| Auswahl | Wirkung |
|---|---|
| Dateien behalten | Nur in CertPilot löschen, auf dem Ziel bleibt alles, wie es ist. |
| Auch Dateien löschen | CertPilot entfernt die selbst geschriebenen Dateien und den Zielordner, wenn er danach leer ist. Fremde Dateien bleiben liegen. Klappt das nicht (z. B. Server nicht erreichbar), wird nichts gelöscht. |

Der Dienst auf dem Ziel wird dabei nicht neu geladen. Verweist er noch auf die
Dateien, vorher seine Konfiguration anpassen. Ziele, deren Modul keine Dateien
entfernen kann, werden nur in CertPilot gelöscht.

## Ziele und DNS-Zugänge

Beide Seiten funktionieren gleich:

- **Ziele:** Systeme, die Zertifikate bekommen (z. B. ein Apache-Server oder eine Firewall). Jedes Ziel gehört zu einem Zielmodul.
- **DNS-Zugänge:** Zugangsdaten zu DNS-Anbietern. CertPilot braucht sie, um Zertifikate bei Let's Encrypt zu holen.

**Hinzufügen:** Schaltfläche oben rechts, dann das Modul wählen und das
Formular ausfüllen. Welche Felder es gibt, bestimmt das Modul. Erklärungen
stehen unter jedem Feld; **Anleitung öffnen** oben im Formular zeigt die
Doku-Seite des Moduls. Ein Modul kann beliebig oft verwendet werden, z. B. für zwei
nginx-Server.

**Geheimnisse** (Passwörter, API-Schlüssel, mit 🔒 markiert) werden
verschlüsselt gespeichert und nie wieder angezeigt. Beim Bearbeiten bedeutet
ein leeres Feld: bisherigen Wert behalten. Wer einen neuen Wert einträgt,
ersetzt den alten.

**Ziel ändern:** Ändert sich etwas außer dem Namen und den Geheimnissen (z. B.
Host, Port, Dienste), gilt der bisher verteilte Stand nicht mehr als sicher
vorhanden: Alle Zuweisungen dieses Ziels werden beim nächsten Lauf neu
verteilt, auch wenn sich am Zertifikat nichts geändert hat. Ein neues Passwort
allein löst das nicht aus.

**Verbindung testen:** prüft Erreichbarkeit, Zugangsdaten und Rechte, ohne
etwas zu verändern. Das Ergebnis erscheint oben auf der Seite und im
Protokoll.

**Löschen:** mit Rückfrage. Wird im Protokoll festgehalten. Ein DNS-Zugang,
den noch ein Zertifikat verwendet, lässt sich nicht löschen. Ein Ziel wird mit
allen seinen Zuweisungen gelöscht; ob die Dateien auf dem Ziel mit gelöscht
werden, fragt CertPilot nach (siehe [Zuweisungen](#zuweisungen)).

**SSH-Ziele** (Linux-Server, Apache, nginx) zeigen unter **Server einrichten**
ein fertiges Skript: kopieren, als root auf dem Zielserver in die Shell
einfügen, fertig. Es legt Benutzer, Schlüssel, Grundordner und (falls die
Befehle mit sudo laufen) eine passende sudo-Regel an und endet mit
„✔ CertPilot: Server eingerichtet.“ Details: [Linux-Server (SSH)](module/linux-ssh.md#einrichtung).

**Securepoint UTM:** CertPilot meldet sich mit einem eigenen Admin-Benutzer
und Passwort an. Bei der Zuweisung wird angehakt, welche Dienste der UTM das
Zertifikat bekommen (Weboberfläche, Mailrelay, Reverse-Proxy …). Details:
[Securepoint UTM](module/securepoint.md).

**Synology DSM:** CertPilot meldet sich mit einem eigenen Benutzer der Gruppe
„administrators“ an der DSM-API an, importiert das Zertifikat neu und hängt
die Dienste des bisherigen Zertifikats um (alle oder nur die gewählten).
Details: [Synology DSM](module/synology.md).

**Microsoft Exchange:** CertPilot spricht PowerShell-Remoting über den
vorhandenen WinRM-Dienst des Exchange-Servers (Port 5985), meldet sich nur
per Kerberos an und verschlüsselt jede Nachricht. Bei der Zuweisung wird
angehakt, welche Dienste das Zertifikat bekommen (IIS, SMTP, IMAP, POP), und
ob der Reverse-Proxy davor dasselbe Zertifikat ausliefern muss. Details:
[Microsoft Exchange](module/exchange.md).

**Windows-Server (Dateien):** Gleiche Verbindung wie bei Exchange (WinRM, nur
Kerberos). CertPilot schreibt das Zertifikat als Datei in einen frei
wählbaren Ordner, z. B. als PFX mit festem Passwort und festem Dateinamen für
Tomcat, und startet danach den angegebenen Windows-Dienst neu. Details:
[Windows-Server (Dateien)](module/windows-dateien.md).

## Einstellungen

| Einstellung | Bedeutung |
|---|---|
| E-Mail-Adresse für Let's Encrypt | Adresse des Let's-Encrypt-Kontos. Let's Encrypt schreibt nur bei wichtigen Änderungen. |
| Let's-Encrypt-Umgebung | **Testumgebung (Staging):** Zertifikate zum Ausprobieren. Browser vertrauen ihnen nicht, dafür gibt es großzügige Limits. **Produktion:** echte Zertifikate. Erst umstellen, wenn ein Test geklappt hat. |
| DNS-Server für die Prüfung | Im Normalfall leer. Nur nötig, wenn das interne DNS (z. B. Active Directory) dieselbe Domain ebenfalls führt (Split-DNS) oder die Ausstellung mit „time limit exceeded“ abbricht: dann öffentliche DNS-Server eintragen, z. B. `1.1.1.1, 8.8.8.8`. Siehe [Zertifikate: Ausstellung dauert lange](zertifikate.md#ausstellung-dauert-lange-oder-bricht-mit-zeitlimit-ab). |
| Erneuern ab … Tagen vor Ablauf | Let's-Encrypt-Zertifikate gelten 90 Tage. Standard: 30 Tage vor Ablauf erneuern (erlaubt 5 bis 60). |
| Zuweisungen regelmäßig prüfen | Aus, alle 6 oder 12 Stunden, täglich (Standard) oder wöchentlich. Siehe [Zuweisungen](#zuweisungen). |
| Bei Abweichung neu verteilen | Schlägt die regelmäßige Prüfung fehl, verteilt CertPilot einmal neu (nur bei Zuweisungen mit „automatisch verteilen“). Standard: aus. |
| Täglich sichern | Legt jeden Tag eine Sicherung der Datenbank in `/home/certpilot/backups` ab (Standard: an). Siehe [Sicherung](#sicherung). |
| Automatische Sicherungen aufbewahren | Wie viele der neuesten automatischen Sicherungen erhalten bleiben (Standard: 14). Von Hand erstellte bleiben immer. |
| Zwei-Faktor-Anmeldung | **Freiwillig**, **Pflicht für Administratoren** oder **Pflicht für alle**. Wer betroffen ist und noch keine eingerichtet hat, kommt nach der Anmeldung nur noch auf „Mein Konto“, bis sie eingerichtet ist. |

Einstellungen ändern dürfen nur Administratoren.

### E-Mail-Benachrichtigung

CertPilot schreibt Mails über einen SMTP-Server. Einrichten unter
**Einstellungen → E-Mail-Benachrichtigung**:

| Feld | Bedeutung |
|---|---|
| E-Mail-Benachrichtigung einschalten | Hauptschalter. Ohne ihn geht keine Mail raus, auch nicht für einzelne Zertifikate. |
| SMTP-Server, Port, Verschlüsselung | z. B. `mail.example.org`, 587 mit STARTTLS, 465 mit TLS, 25 ohne Verschlüsselung |
| Zertifikat des Mailservers prüfen | Nur ausschalten, wenn der interne Mailserver ein selbst signiertes Zertifikat hat. |
| Benutzer, Passwort | Leer lassen, wenn der Server ohne Anmeldung annimmt. Das Passwort wird verschlüsselt gespeichert; ein leeres Feld behält das gespeicherte. |
| Absender, Empfänger | Empfänger kommagetrennt |
| Auch an Administratoren | zusätzlich an alle aktiven Administratoren mit E-Mail-Adresse unter „Mein Konto“ |
| Bei Fehlern | Erneuerung oder Verteilung im Hintergrund fehlgeschlagen (Standard: ein) |
| Bei Erfolg | jede erfolgreiche Erneuerung und Verteilung im Hintergrund (Standard: aus) |
| Vor Ablauf warnen, Warnen … Tage vor Ablauf | je Schwelle eine Mail, Standard „14, 7, 1“ (Standard: ein) |
| Adresse von CertPilot | für Links in den Mails, z. B. `https://certpilot.example.org:8443` |

**Testmail senden** prüft die gespeicherten Einstellungen. Ohne Adresse geht
die Testmail an die eingetragenen Empfänger, sonst an die eigene Adresse.

Wann Mails verschickt werden:

- Nur für Läufe im Hintergrund (automatische Erneuerung, automatische
  Verteilung, Wiederholungen). Wer selbst auf „Erneuern“ oder „Verteilen“
  klickt, sieht das Ergebnis ohnehin. Trockenläufe lösen nie eine Mail aus.
- Fehler (auch eine fehlgeschlagene regelmäßige Prüfung): höchstens eine Mail
  je Tag und Zertifikat bzw. Zuweisung, solange der Fehler anhält. Klappt es wieder, kommt eine Entwarnung.
- Ablaufwarnung: je Schwelle und Zertifikatsversion eine Mail; der stündliche
  Lauf prüft das. Nach einer Erneuerung beginnt es von vorn.
- Kann eine Mail nicht verschickt werden, steht das im Protokoll (Bereich
  „E-Mail“). Erneuerung und Verteilung sind davon nicht betroffen.

Jedes Zertifikat kann die Vorgaben auf seiner Seite unter
**E-Mail-Benachrichtigung** übersteuern: je Ereignis „Standard“, „Ein“ oder
„Aus“, dazu auf Wunsch eigene Empfänger, die dann statt der allgemeinen
Empfänger gelten. Ändern dürfen das Administratoren und Bediener.

Unter **SSH-Schlüssel** steht der öffentliche Schlüssel, mit dem sich
CertPilot an SSH-Zielen anmeldet, samt Fingerabdruck. Er wird beim ersten
Aufruf erzeugt und gilt für alle SSH-Ziele.

Jede Änderung steht im Protokoll.

Technische Einstellungen wie Datenbank, Port und Hauptschlüssel stehen
weiterhin in der `.env` (siehe [Installation](installation.md)).

## Sicherung

Nur für Administratoren. Die Seite **Sicherung** listet die Sicherungen in
`/home/certpilot/backups` auf dem Docker-Host:

| Schaltfläche | Bedeutung |
|---|---|
| Jetzt sichern | Legt sofort eine Sicherung an („von Hand“, wird nie automatisch gelöscht). |
| Herunterladen | Lädt die Sicherung im Browser herunter (steht im Protokoll). |
| Löschen | Löscht die Datei nach Rückfrage. |

Eine Sicherung enthält alle Zertifikate mit Versionen, Ziele, DNS-Zugänge,
Zuweisungen, Benutzer, Einstellungen und das Protokoll, dazu das ACME-Konto
und die gelernten SSH-Server-Schlüssel. Zugangsdaten und private Schlüssel
bleiben darin verschlüsselt. Zum Einspielen braucht es deshalb denselben
Hauptschlüssel (`CERTPILOT_SECRET_KEY`) aus der `.env`. Die genaue Aufstellung
steht unter [Was in der Sicherung steckt](sicherung.md#was-in-der-sicherung-steckt).

Die Datei (`.json.gz`) ist gepackt und nicht zum Lesen gedacht. Einspielen
ersetzt alle Daten und geht nur auf dem Docker-Host:
[Sicherung von CertPilot einspielen](sicherung.md#sicherung-von-certpilot-einspielen).
Die Seite zeigt den passenden Befehl an, **Anleitung** oben rechts führt zu
dieser Beschreibung.

## Hilfe

**Hilfe** in der Navigation zeigt diese Dokumentation direkt in CertPilot an.
Jedes Modulformular verlinkt oben auf seine Anleitung.

## Module

**Module** in der Navigation. Zeigt alle verfügbaren Module mit Version, Beschreibung und Doku-Seite und
dazu die verfügbaren Zertifikatsformate. Kann ein Modul nicht geladen werden
(z. B. nach einem fehlerhaften eigenen Modul), steht der Fehler oben auf
dieser Seite. Der Rest von CertPilot läuft trotzdem weiter.

## Protokoll

Zeigt die letzten 200 Ereignisse, neueste zuerst: Zeit (in der Zeitzone `TZ`
aus der `.env`), Bereich, Aktion, Ergebnis, Benutzer und Meldung.

Bisher protokolliert werden:

| Bereich | Aktion | Wann |
|---|---|---|
| anmeldung | login | jede erfolgreiche oder fehlgeschlagene Anmeldung, inklusive Sperre |
| anmeldung | logout | Abmelden |
| konto | benutzer_angelegt | neuer Benutzer (Kommandozeile) |
| konto | passwort_gesetzt | Passwort geändert (Oberfläche) oder neu gesetzt (Kommandozeile) |
| target / dns | angelegt, geaendert, geloescht | Ziel bzw. DNS-Zugang angelegt, geändert oder gelöscht |
| target / dns | verbindungstest | Verbindungstest mit Ergebnis |
| einstellungen | geaendert | Einstellungen geändert (welche) |
| zertifikat | angelegt, geaendert, geloescht | Zertifikat angelegt, geändert oder gelöscht |
| zertifikat | ausstellung | jede Ausstellung (manuell oder automatisch, mit Anlass), Ergebnis, Gültigkeit, Fingerprint |
| zertifikat | importiert | Import eines Zertifikats oder einer neuen Version |
| zertifikat | heruntergeladen | Download (mit Format); enthält den privaten Schlüssel |
| zuweisung | angelegt, geaendert, geloescht | Zuweisung angelegt, geändert oder gelöscht |
| verteilung | verteilung, trockenlauf | jede Verteilung und jeder Trockenlauf mit Ergebnis, Anlass und ob zurückgerollt wurde |

## Benutzer und Rollen

Unter **Benutzer** (nur für Administratoren) legt man persönliche Konten an:
Benutzername, Anzeigename, E-Mail-Adresse, Rolle und ein erstes Passwort.

| Rolle | Darf |
|---|---|
| Administrator | alles, auch Benutzer verwalten, Einstellungen ändern, eigene Befehle für Zielserver setzen und Zertifikate mit Schlüssel herunterladen |
| Bediener | Zertifikate, Ziele, DNS-Zugänge und Zuweisungen anlegen, ändern, verteilen; keine eigenen Befehle für Zielserver, kein Herunterladen privater Schlüssel |
| Nur lesen | alles ansehen, nichts ändern; kein Herunterladen privater Schlüssel |

**Grenzen der Rolle „Bediener“.** Nur Administratoren dürfen:

- **eigene Befehle für Zielserver** setzen oder ändern: Prüf- und
  Neuladebefehl beim Linux-Server, Test- und Neuladebefehl bei nginx und
  Apache. Solche Befehle laufen mit dem gemeinsamen SSH-Schlüssel von
  CertPilot auf dem Zielserver. Bediener können Ziele und Zuweisungen weiter
  anlegen und bearbeiten. Neue Ziele bekommen dann die Standardbefehle, neue
  Zuweisungen keine Befehle. Bei bestehenden bleiben die Befehle, wie ein
  Administrator sie gesetzt hat. Das Feld ist für Bediener gesperrt, und der
  Server lehnt Änderungen daran ab.
- **Zertifikate mit privatem Schlüssel herunterladen.**

Was bleibt: Bediener können Adresse, Benutzer und Pfade eines Ziels ändern
und Zertifikate samt Schlüssel dorthin verteilen. Jede Änderung an einem
Ziel und jede Verteilung steht mit Benutzername im Protokoll. Bediener deshalb nur Personen geben, denen man auch die Zielserver
anvertraut. Den privaten SSH-Schlüssel selbst, Benutzer, Einstellungen und
Sicherungen sieht und ändert nur ein Administrator. Auf den Zielservern
begrenzen ein eigener Benutzer ohne root und eine enge sudo-Regel (wie vom
Einrichtungsskript erzeugt) die Reichweite.

Weitere Aktionen je Benutzer: bearbeiten (Rolle, Profil, **deaktivieren**),
Passwort neu setzen (hebt eine Sperre auf und beendet die Sitzungen),
entsperren, Zwei-Faktor-Anmeldung zurücksetzen (z. B. Handy verloren),
löschen. Ein deaktivierter Benutzer wird sofort abgemeldet und kann sich nicht
mehr anmelden. Das eigene Konto lässt sich nicht löschen, deaktivieren oder
herabstufen, und es bleibt immer mindestens ein aktiver Administrator.

Alle Änderungen stehen im Protokoll. Bestehende Benutzer aus Versionen vor
0.14.0 sind Administratoren. Auf der Kommandozeile angelegte Benutzer
ebenfalls.

## Mein Konto

Unter **Mein Konto** (Benutzermenü unten links):

- **Zwei-Faktor-Anmeldung:** „Einrichten“, den QR-Code mit einer
  Authenticator-App scannen (z. B. Microsoft Authenticator, Google
  Authenticator, 2FAS, Aegis oder ein Passwortmanager mit TOTP) und den
  angezeigten Code eingeben. Danach zeigt CertPilot **einmalig zehn
  Wiederherstellungscodes** an: sicher aufbewahren. Jeder funktioniert einmal
  anstelle des Codes aus der App. Neue Codes lassen sich mit einem Code aus der
  App erzeugen (die alten werden dabei ungültig). Abschalten geht mit dem
  Passwort, außer die Zwei-Faktor-Anmeldung ist Pflicht.
  Beim Einrichten beendet CertPilot alle anderen Sitzungen des Kontos (auch
  auf anderen Geräten), weil sie nur mit dem Passwort entstanden sind; die
  eigene Sitzung bleibt angemeldet. Danach gilt eine Sitzung nur, wenn bei
  ihrer Anmeldung der Code eingegeben wurde.
- **Profil:** Anzeigename und E-Mail-Adresse.
- **Passwort ändern:** aktuelles und zweimal das neue Passwort (mindestens 12
  Zeichen). Danach werden **alle Sitzungen** dieses Benutzers beendet, auch auf
  anderen Geräten, und man meldet sich neu an.

Passwort vergessen oder Handy verloren? Ein Administrator hilft unter
**Benutzer**. Gibt es keinen anderen Administrator mehr, siehe
[Installation – Benutzer verwalten](installation.md#benutzer-verwalten).
