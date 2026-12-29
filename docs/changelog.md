# Changelog

Alle nennenswerten Änderungen an CertPilot. Versionen folgen dem Schema
`Hauptversion.Nebenversion.Korrektur`.

## [0.28.2] – 2026-12-29

### Sicherheit
- **Vite auf 8.3.8 aktualisiert** (Hinweis von Dependabot, „Network-exposed development server permits remote code execution“). Betroffen ist nur der Entwicklungsserver von Vite (`npm run dev`), den CertPilot im Betrieb nicht startet: Das Image enthält nur die fertig gebaute Oberfläche. Das Update schließt die Lücke trotzdem für alle, die an der Oberfläche entwickeln.

## [0.28.1] – 2026-12-29

### Behoben
- **Synology: Prüfung schlug gelegentlich mit „Sitzung ungültig (Fehlercode 119)“ fehl,** eine Prüfung von Hand kurz danach war grün. DSM verwirft ab und zu eine gerade vergebene Sitzung. CertPilot meldet sich bei „Sitzung ungültig“, „abgelaufen“ oder „durch doppelte Anmeldung beendet“ jetzt einmal neu an und wiederholt die Anfrage. Mit Zwei-Faktor-Code wartet es dafür auf den nächsten Code, weil DSM jeden Code nur einmal annimmt.

## [0.28.0] – 2026-12-15

### Neu
- **DNS-Modul „AutoDNS (InterNetX)“** für Domains, deren DNS bei AutoDNS liegt (login.autodns.com). Let's Encrypt, auch Wildcards, über die JSON-API von AutoDNS. Der Verbindungstest sucht nur lesend die DNS-Zonen. CertPilot wartet bis zu 10 Minuten, bis alle Nameserver den TXT-Eintrag ausliefern. Doku mit Anleitung für einen eigenen API-Benutzer mit minimalen Rechten: [AutoDNS](dns/autodns.md).

## [0.27.1] – 2026-12-15

### Behoben
- **TLS-Prüfung: „Name or service not known“, wenn im Feld „Prüfen: Adresse“ eine URL steht** (z. B. `https://app.example.org`). CertPilot nimmt jetzt aus einer URL oder aus „Name:Port“ nur den Servernamen. Ein Port in der Adresse geht vor dem Port-Feld. Gilt für alle Zielmodule.

## [0.27.0] – 2026-12-15

### Neu
- **Zielmodul „Windows-Server (Dateien)“.** Schreibt das Zertifikat per PowerShell-Remoting (WinRM, nur Kerberos, jede Nachricht verschlüsselt) als Datei in einen beliebigen Ordner auf einem Windows-Server und startet danach auf Wunsch einen Windows-Dienst neu, z. B. als PFX mit festem Passwort für Tomcat. Format (PFX, PEM, DER/CER), Zielordner und Dateiname legt jede Zuweisung fest. Fehlende Ordner legt CertPilot an. Vorhandene Dateien werden vorher gesichert und beim Rücksprung zurückgespielt. Prüfung durch Zurücklesen der Datei und auf Wunsch per TLS, nach einem Dienstneustart bis zu 2 Minuten lang. Auf dem Server wird nichts installiert. Doku: [Windows-Server (Dateien)](module/windows-dateien.md).

## [0.26.4] – 2026-12-14

### Behoben
- **Exchange: Mit „IIS danach neu starten (iisreset)“ scheiterte die Prüfung nach dem Verteilen mit „503 Service Unavailable“, und auch der Rücksprung kam nicht durch.** Direkt nach dem Neustart nimmt der Exchange-Endpunkt `/PowerShell` noch keine Verbindungen an. Prüfung und Rücksprung warten jetzt bis zu vier Minuten auf Exchange und versuchen es alle zehn Sekunden erneut (bei 503/502, „Access Denied“ und abgebrochenen Verbindungen). Andere Fehler melden sie weiterhin sofort.

## [0.26.3] – 2026-12-14

### Behoben
- **Exchange: „A command that prompts the user failed … Soll das vorhandene SMTP-Standardzertifikat überschrieben werden?“** Schalter wie `-Force` kamen am Exchange-Endpunkt ohne Wert nicht als „an“ an, `Enable-ExchangeCertificate` wollte deshalb nachfragen. CertPilot überträgt Schalter jetzt ausdrücklich als `-Force:$true`.

## [0.26.2] – 2026-12-14

### Verbessert
- **Schnellerer Image-Bau bei Updates.** Die Python-Abhängigkeiten (darunter gssapi und krb5, die aus dem Quelltext kompiliert werden) werden in einer eigenen Schicht installiert, die Docker wiederverwendet, solange sich `pyproject.toml` nicht ändert. Zusätzlich hält ein pip-Zwischenspeicher die gebauten Pakete. Das erste Update auf 0.26.2 baut noch einmal alles, danach dauert ein Update ohne neue Abhängigkeiten nur noch Sekunden statt Minuten.
- Die Version steht nur noch in `app/certpilot/__init__.py` (`pyproject.toml` liest sie von dort).

## [0.26.1] – 2026-12-14

### Behoben
- **Exchange: Verteilung scheiterte immer mit „Die HTTPS-Bindung der Default Web Site zeigt noch auf …“** und sprang zurück, obwohl Exchange die Bindung umgestellt hatte. CertPilot las den Fingerabdruck über `Get-WebBinding`; das Modul WebAdministration behält ihn innerhalb einer PowerShell-Sitzung im Zwischenspeicher. Jetzt wird er bei jedem Lesen frisch aus http.sys geholt (`netsh http show sslcert`, unabhängig von der Sprache des Servers).
- Exchange: Ein Zertifikat, das noch an irgendeiner HTTPS-Bindung hängt (z. B. der internen Bindung `127.0.0.1:443`), wird beim Aufräumen nie gelöscht. Der Verbindungstest zeigt solche weiteren Bindungen an.

## [0.26.0] – 2026-12-14

Umsetzung des zweiten Prüfberichts des ISB.

### Sicherheit
- **Exchange: Code-Einschleusung über PowerShell-Anführungszeichen geschlossen.** PowerShell behandelt neben `'` auch die typografischen Zeichen ‘ ’ ‚ ‛ als einfache Anführungszeichen; zwei davon wurden beim Maskieren nicht verdoppelt. Ein präparierter Name eines Zertifikats hätte so Befehle auf dem Exchange-Server ausführen können. Alle fünf Zeichen werden jetzt verdoppelt; Name und Passwort beim Import gehen zusätzlich Base64-kodiert ins Skript, Fingerabdrücke werden vorher auf 40 Hex-Zeichen geprüft. Getestet auch mit echter PowerShell.
- **Sicherung mit Prüfsumme (Format 3).** HMAC-SHA256 über den ganzen Inhalt, Schlüssel aus dem Hauptschlüssel abgeleitet. Eine veränderte Sicherung (z. B. ein eingeschmuggelter Administrator) wird vor jeder Änderung abgelehnt. Ältere Sicherungen lassen sich mit Hinweis weiter einspielen.
- **Anmeldebremse:** je Absender-Adresse höchstens 10 Anmeldeversuche pro Minute, höchstens 4 Passwortprüfungen gleichzeitig. Darüber HTTP 429 „Zu viele Anmeldeversuche“.

### Verbessert
- **Einspielen einer Sicherung in einer einzigen Transaktion:** Löschen, Schema, Daten und Migration werden gemeinsam festgeschrieben oder gemeinsam zurückgerollt. Vorher werden alle verschlüsselten Werte probeweise entschlüsselt, und CertPilot legt automatisch eine Sicherung des aktuellen Stands an (`certpilot-vor-einspielen-…`).
- **Sicherung liest einen konsistenten Schnappschuss** (PostgreSQL: REPEATABLE READ, nur lesend). Zwei Sicherungen in derselben Sekunde bekommen verschiedene Namen.
- **Ziel geändert → neu verteilen:** Ändern sich Host, Port, Dienste o. Ä. eines Ziels, werden alle seine Zuweisungen beim nächsten Lauf neu verteilt. Ein neues Passwort allein löst das nicht aus.
- **STARTTLS-Prüfung** mit Gesamtfrist von 30 Sekunden und höchstens 100 Antwortzeilen.
- Synology: Die Beschreibung importierter Zertifikate enthält den Anfang des Fingerabdrucks, z. B. `CertPilot: *.example.org bis 2027-03-14 (A1B2C3D4)`. So wird auch ein am selben Tag neu ausgestelltes Zertifikat (z. B. anderer Schlüsseltyp) neu importiert. Ältere Beschreibungen werden weiter als eigene erkannt.
- CI: Die Oberfläche wird bei jedem Push in fünf Fensterbreiten auf überlaufende Kästen geprüft (`frontend/scripts/ueberlauf-pruefen.cjs`); der PowerShell-Test läuft mit echtem `pwsh`.

### Behoben
- **PFX-Dateien galten bei der Prüfung immer als verändert** (Linux-Server, Apache, nginx, lokaler Export ohne TLS-Prüfung): PKCS#12 sieht bei jedem Erzeugen anders aus. Verglichen wird jetzt der Inhalt (Zertifikat, Kette, Schlüssel).
- **Kein Rücksprung bei Verbindungsabbruch** während des Neuladebefehls (SSH-Ziele) oder bei einem Schreibfehler mittendrin (lokaler Export): Die Sicherung der alten Dateien wird jetzt auch in diesen Fällen mitgegeben, der Rücksprung greift.

### Einmalig nach dem Update
- Unter **Sicherung** eine neue Sicherung anlegen (Format 3 mit Prüfsumme).

## [0.25.1] – 2026-12-14

### Behoben
- **Oberfläche: Kästen ragten über den Rand.** Lange Einträge in Auswahlboxen (z. B. Schlüsseltyp), der SSH-Schlüssel mit Fingerabdruck in den Einstellungen und die Liste auf „Über CertPilot“ schoben ihre Spalte bei schmaleren Fenstern über den Rand der Karte hinaus. Spalten in Rastern dürfen jetzt schmaler als ihr Inhalt werden, Auswahlboxen kürzen lange Texte mit „…“, lange Kennungen brechen um. Geprüft im Browser bei 390 bis 1440 Pixel Breite auf allen Seiten.

## [0.25.0] – 2026-12-14

### Neu
- **Exchange: Schalter „IIS danach neu starten (iisreset)“** in der Zuweisung, Standard aus. Führt ganz am Ende des Verteilens `iisreset /noforce` aus und wartet, bis IIS wieder antwortet. Ein Fehler dabei wird gemeldet, macht die Verteilung aber nicht rückgängig.

## [0.24.0] – 2026-12-14

### Neu
- **Exchange: Schalter „Exchange Back End (Port 444)“** in der Zuweisung. Stellt auch die HTTPS-Bindung der IIS-Site „Exchange Back End“ auf das neue Zertifikat um (Exchange selbst tut das nie). Für Server, bei denen dort früher von Hand ein eigenes Zertifikat gebunden wurde. Mit Prüfung und Rücksprung. Standard aus.
- Exchange: Der Verbindungstest zeigt, welches Zertifikat an „Exchange Back End“ hängt. Ein dort gebundenes Zertifikat löscht CertPilot beim Aufräumen nie.

### Behoben
- **Exchange: „keine Dienste“ bei allen Zertifikaten.** Exchange liefert die Dienste je nach Weg als Text oder als Zahl (Flags). Beides wird jetzt gelesen. Bleibt es unlesbar, zeigt der Verbindungstest einen Hinweis.

## [0.23.0] – 2026-12-14

### Sicherheit
- **Rolle „Bediener“ enger:** Eigene Befehle für Zielserver (Prüf- und Neuladebefehl beim Linux-Server, Test- und Neuladebefehl bei nginx und Apache) setzen und ändern nur noch Administratoren. Bediener sehen die Felder gesperrt. Der Server lehnt jede Änderung daran ab, auch über die API. Neue Ziele eines Bedieners bekommen die Standardbefehle, neue Zuweisungen keine Befehle.
- **Herunterladen von Zertifikaten mit privatem Schlüssel** nur noch für Administratoren.
- Module können Felder als `admin_only` kennzeichnen.

### Behoben
- **Exchange: „0 Zertifikat(e) auf dem Server“** beim Verbindungstest, obwohl IIS und SMTP ein Zertifikat hatten. Die Zertifikatsliste kommt jetzt aus dem Computerspeicher über WinRM, die Dienste je Zertifikat weiter von Exchange. Kann CertPilot die Antwort von Exchange nicht lesen, zeigt der Verbindungstest einen Hinweis mit Objekttyp und Eigenschaftsnamen.

### Doku
- Exchange: Abschnitt „Dienstkonto härten“: normale Windows-Anmeldung per Gruppenrichtlinie verweigern, Protected Users, AES, kein Postfach, eigene Rollengruppe statt „Server Management“, Überwachung.
- Benutzer und Rollen: Grenzen der Rolle „Bediener“.

## [0.22.1] – 2026-12-14

### Behoben
- **Exchange: „Active Directory operation failed on . The supplied credential … is invalid“.** Das Exchange-Snap-in in der WinRM-Sitzung konnte das Active Directory nicht erreichen (Kerberos-Doppel-Hop). Die Exchange-Cmdlets laufen jetzt über den Exchange-eigenen PowerShell-Endpunkt `/PowerShell` im IIS (Port 80, Kerberos, verschlüsselt), wie bei der Exchange-Verwaltungsshell. Über WinRM (Port 5985) laufen nur noch Zertifikatsimport, IIS-Bindung und Neustart der IMAP/POP-Dienste. Keine Delegierung, kein CredSSP.

### Neu
- Exchange-Ziel: Feld „Exchange-PowerShell-Port“ (Standard 80). **Port 80 vom Docker-Host zum Exchange-Server muss erreichbar sein.**

### Doku
- Exchange: beide Endpunkte und der Doppel-Hop erklärt, Einzeiler mit `Add-PSSnapin` für normale PowerShell, `RemotePowerShellEnabled`, Prüfung des Endpunkts, neue Einträge in der Fehlersuche.

## [0.22.0] – 2026-12-14

Sicherheitsüberarbeitung nach einem Code-Review.

### Sicherheit
- **Sitzungen und Zwei-Faktor-Anmeldung:** Jede Sitzung merkt sich, ob bei ihrer Anmeldung der zweite Faktor bestanden wurde. Für Benutzer mit Zwei-Faktor-Anmeldung gilt nur noch eine solche Sitzung. Beim Einrichten der Zwei-Faktor-Anmeldung werden alle anderen Sitzungen beendet und die eigene erneuert. Vorher blieb eine nur mit Passwort entstandene Sitzung gültig und bekam nach dem Einrichten (auch bei Pflicht-2FA) wieder Zugriff. Wer die Zwei-Faktor-Anmeldung nutzt, meldet sich nach dem Update einmal neu an.
- **Begonnene Anmeldungen werden verworfen** bei eigenem Passwortwechsel, Passwortreset (Oberfläche und Kommandozeile), Deaktivieren und Zurücksetzen der Zwei-Faktor-Anmeldung (Oberfläche und Kommandozeile). Vorher ließ sich eine mit dem alten Passwort begonnene Anmeldung noch bis zu 5 Minuten mit einem Code abschließen.
- **Codes wirklich nur einmal:** Verbrauch von TOTP-Code und Wiederherstellungscode, Zählung der Versuche und Abschluss des Zwischenschritts sind jetzt atomar in der Datenbank. Gleichzeitige Anfragen können denselben Code nicht mehr zweimal verwenden, Fehlversuche gehen nicht mehr verloren. Getestet auch mit parallelen Anfragen gegen PostgreSQL.
- **Sicherung:** Die Dateien aus `data/` (privater Schlüssel des ACME-Kontos, gelerntes Vertrauen der Ziele) werden in der Sicherung mit dem Hauptschlüssel verschlüsselt (Sicherungsformat 2). Bisher standen sie nur Base64-kodiert darin. Vor dem Einspielen werden Hauptschlüssel und alle Dateien probeweise entschlüsselt, bevor etwas gelöscht wird. **Nach dem Update eine neue Sicherung anlegen und alte Sicherungen löschen** (siehe Sicherung → „Sicherungen aus 0.21.0 und älter“). Alte Sicherungen lassen sich weiter einspielen, mit Hinweis.
- **SSH-Upload:** Dateien werden auf dem Ziel unter einem zufälligen Namen exklusiv und gleich mit Rechten 600 angelegt, erst dann beschrieben, Gruppe und endgültige Rechte gesetzt und atomar umbenannt. Vorhandene Dateien oder Symlinks mit dem temporären Namen werden nie benutzt; bei Fehlern wird die temporäre Datei entfernt. Vorher konnte ein privater Schlüssel je nach umask kurz für andere lesbar sein.
- **Healthcheck:** `/health` antwortet ohne Anmeldung nur noch mit „ok“ oder „fehler“ (HTTP 200/503), ohne Prüfungsdetails, Versionen oder Fehlermeldungen, und führt die Prüfungen höchstens alle 15 Sekunden aus. Die Einzelheiten stehen angemeldet auf der Übersicht.
- Lokales Schreiben privater Dateien (`write_private`) legt die temporäre Datei exklusiv an und folgt keinem Symlink.

### Neu
- Die Sicherung enthält auch die gelernten TLS-Fingerprints der Ziele (`tls_fingerprints.json`, z. B. Synology). Nach einer Wiederherstellung bleibt das Vertrauen in selbstsignierte NAS-Zertifikate erhalten. Dateiauswahl und Wiederherstellung sind auf ACME-Konto und Vertrauensdateien der Ziele begrenzt.

### Geändert
- Doku: Reichweite der Rolle „Bediener“ (private Schlüssel, Ziele, eigene SSH-Befehle mit dem gemeinsamen SSH-Schlüssel) beschrieben.
- Das Einrichtungsskript liest die Prüfergebnisse im Container statt über `/health`.
- Datenbank: Migration 0009 (`login_sessions.second_factor`, `users.recovery_version`).

## [0.21.0] – 2026-12-14

### Neu
- **Zielmodul Microsoft Exchange:** spielt das Zertifikat per PowerShell-Remoting auf einen Exchange-Server ein (getestet mit Exchange Server SE auf Windows Server 2019). Es wird kein zusätzlicher Dienst gebraucht: CertPilot nutzt den vorhandenen WinRM-Dienst (Port 5985), meldet sich **nur per Kerberos** an (kein NTLM, auch nicht als Rückfall) und verschlüsselt jede Nachricht.
  - Import in den Computerspeicher mit Anzeigename „CertPilot <Name> bis <Datum>“, Zwischenzertifikate in „Zwischenzertifizierungsstellen“.
  - Dienste wählbar: IIS (Outlook im Web, ActiveSync, EWS …), SMTP (Standardzertifikat), IMAP und POP (Zertifikatsname, Neustart der Dienste).
  - Schalter **Reverse-Proxy vergleichen**: prüft, ob der Proxy vor Exchange dasselbe Zertifikat ausliefert wie der Exchange-Server.
  - Trockenlauf, Prüfung (Bindung, SMTP-Standard, TLS, optional SMTP per STARTTLS), Rücksprung auf die vorherigen Zertifikate, Aufräumen alter CertPilot-Zertifikate.
- Doku-Seite [Microsoft Exchange](module/exchange.md): Dienstkonto, Kerberos-Voraussetzungen, Firewall, Reverse-Proxy, Fehlerbehebung.

### Geändert
- Dockerfile: Die Python-Pakete werden in einer eigenen Stufe gebaut (gssapi und krb5 brauchen einen Compiler und `libkrb5-dev`); das fertige Image enthält nur die Laufzeitbibliotheken von MIT Kerberos.
- Lokale Entwicklung braucht `libkrb5-dev` (siehe Architektur → Entwicklung).
- Automatische Tests auf GitHub bauen jetzt auch das Container-Image und prüfen, ob Kerberos, lego und CertPilot darin starten.

## [0.20.2] – 2026-12-14

### Neu
- README: Screenshots der Oberfläche mit erfundenen Beispieldaten, Abzeichen für Tests und Lizenz.
- Automatische Tests auf GitHub bei jedem Push: Python-Tests (auch gegen PostgreSQL 18), Bau der Oberfläche, Prüfung des Einrichtungsskripts.
- Projektangaben (Autor, Links zu Repository, Doku, Issues, Changelog) in `pyproject.toml` und `frontend/package.json`.

### Geändert
- Dockerfile: Die README wird für die Paketangaben mit kopiert; Screenshots und `.github` gelangen nicht ins Image.

## [0.20.1] – 2026-12-14

### Geändert
- Das Repository ist öffentlich. Klonen und Updates laufen per HTTPS ohne Deploy-Key; bestehende Installationen mit Deploy-Key funktionieren weiter (Umstellung siehe Installation).
- Neue Datei `SECURITY.md`: Sicherheitslücken vertraulich über GitHub melden.

## [0.20.0] – 2026-12-14

### Neu
- Einstellung **DNS-Server für die Prüfung**: lego ermittelt die zuständigen Nameserver über diese Server statt über die des Systems. Nötig bei Split-DNS, wenn das interne DNS (z. B. Active Directory) dieselbe Domain führt; sonst wartet die Ausstellung bis zum Zeitlimit auf einen TXT-Eintrag, der intern nie ankommt.
- Die Ausgabe von lego steht schon während der Ausstellung in `logs/lego/` (Fortschritt mit `tail -f`); der Hinweis auf der Seite des Zertifikats nennt den Befehl.
- Bricht die Ausstellung mit `propagation: time limit exceeded` ab, erklärt die Fehlermeldung die üblichen Ursachen und die Abhilfe.

### Geändert
- Hilfe: neuer Abschnitt „Ausstellung dauert lange oder bricht mit Zeitlimit ab“ (Zertifikate), Ergänzungen bei IONOS und den Einstellungen.

## [0.19.0] – 2026-12-14

### Neu
- **Einrichtungsskript** `docker/einrichten.sh`: richtet einen Docker-Host mit wenigen Fragen ein (Erreichbarkeit, Port, Namen für das HTTPS-Zertifikat, Zeitzone), legt bei Bedarf den Benutzer `certpilot`, alle Datenordner, die `.env` mit zufälligen Geheimnissen und den Compose-Link an, baut und startet CertPilot, wertet die Statusprüfungen aus und legt auf Wunsch den ersten Administrator an.
- Das Skript behebt kleine Fehler selbst: falscher Eigentümer oder zu offene Rechte der Ordner (z. B. von Docker als root angelegter Ordner `postgres`), falsche `PUID`/`PGID`, fehlende Einträge in der `.env`, `CERTPILOT_BIND` mit einer Adresse, die der Host nicht hat. Geheimnisse einer bestehenden Datenbank fasst es nie an.
- `--pruefen` prüft eine bestehende Installation, ohne etwas zu ändern; `--ja` läuft ohne Rückfragen (z. B. nach einem Update).
- Kommandozeile: `certpilot benutzer-liste`.

### Geändert
- Installationsanleitung: Erstinstallation mit dem Skript, die bisherigen Schritte stehen als „Manuelle Einrichtung“ darunter. Fehlerbehebung, Update und Umzug verweisen auf das Skript.

### Behoben
- Installationsanleitung: Die Prüfung mit `curl https://127.0.0.1:8443/health` schlug fehl, wenn die Oberfläche (wie im Schritt davor eingestellt) nur auf der LAN-IP lauscht. Die Prüfung nutzt jetzt `docker compose ps` und die Adresse aus der `.env`.
- Installationsanleitung: Gehörte `/home/certpilot` nach dem Klonen als root nicht `certpilot`, fehlte der Hinweis dazu; fehlende Datenordner legt Docker als root an, und die Datenbank startet nicht.

## [0.18.1] – 2026-12-13

### Neu
- Eigene Hilfeseite **Sicherung und Wiederherstellung** mit Eintrag im Inhaltsverzeichnis: was eine Sicherung enthält (und was nicht), Datei ansehen, Einspielen Schritt für Schritt samt Ablauf, Umzug, vollständige Sicherung, Fehlerbehebung. Die Seite „Sicherung“ verlinkt über „Anleitung“ dorthin.

### Behoben
- Hilfe: Links auf Abschnitte (z. B. `bedienung.md#einstellungen`) sprangen nicht an die Stelle, weil Überschriften keine Anker hatten.

## [0.18.0] – 2026-12-13

### Neu
- **Sicherung:** CertPilot sichert die Datenbank täglich nach `/home/certpilot/backups` (gzip-JSON mit allen Tabellen, ACME-Konto und gelernten SSH-Server-Schlüsseln) und behält die neuesten 14 automatischen Sicherungen (einstellbar).
- Neue Seite „Sicherung“ (nur Administratoren): Sicherung von Hand anlegen, herunterladen, löschen; zeigt den Befehl zum Einspielen.
- Kommandozeile: `certpilot sicherung-erstellen` und `certpilot sicherung-einspielen DATEI` (prüft vorher den Hauptschlüssel und die Schema-Version, schreibt die Zertifikatsordner neu; ältere Sicherungen werden nach dem Einspielen migriert).
- Statusprüfung „Ordner backups“, Protokollfilter „Sicherungen“.

### Geändert
- docker-compose: Der Ordner `backups` wird zusätzlich als `/backups` in den App-Container eingebunden. Nach dem Update einmal `docker compose … up -d` (im Update-Befehl enthalten).

## [0.17.0] – 2026-12-13

### Neu
- **TLS-Prüfung per STARTTLS** für SMTP, IMAP, POP3 und FTP (AUTH TLS): Mailserver wie Postfix oder das Mailrelay der UTM lassen sich nach dem Verteilen und bei der regelmäßigen Prüfung direkt auf Port 25/587 prüfen.
- Neues Feld „Prüfen: Protokoll“ in den Zuweisungen (Linux-Server, Apache, nginx, Securepoint UTM, Synology DSM). Standard „Automatisch nach Port“: STARTTLS bei 25, 587, 143, 110 und 21, sonst TLS direkt.

### Geändert
- Bestehende Zuweisungen mit Prüfport 25, 587, 143, 110 oder 21 prüfen ab jetzt automatisch per STARTTLS (vorher schlug die Prüfung dort fehl).

## [0.16.0] – 2026-12-13

### Neu
- **Regelmäßige Prüfung aller Zuweisungen:** CertPilot prüft im eingestellten Abstand (Standard täglich), ob jedes Ziel noch die verteilte Version ausliefert – mit derselben Prüfung wie nach einer Verteilung (Dateien, Zuordnung auf dem Gerät, TLS-Abfrage).
- Bei Abweichung: Zustand „Prüfung fehlgeschlagen“, Mail wie bei Fehlern (höchstens täglich, mit Entwarnung) und auf Wunsch eine automatische Neuverteilung.
- „Jetzt prüfen“ auf der Seite der Zuweisung, mit Ergebnis und Einzelschritten der letzten Prüfung.
- Neue Einstellungen „Zuweisungen regelmäßig prüfen“ und „Bei Abweichung neu verteilen“.
- Protokoll: Filter für Prüfungen und E-Mail.

### Geändert
- Die Übersicht zählt „Zuweisungen mit Fehler“ (fehlgeschlagene Verteilung oder Prüfung).

### Behoben
- Lokaler Export: Eine unlesbare PEM-Datei führte bei der Prüfung zu einem Modulfehler statt zur Meldung „enthält nicht das erwartete Zertifikat“.

## [0.15.2] – 2026-12-13

### Geändert
- **Lizenz:** CertPilot steht jetzt unter der GNU AGPLv3 (AGPL-3.0-only) mit einer Zusatzbedingung nach § 7(b): Der Urhebervermerk muss in der Navigation und auf der Seite „Über CertPilot“ sichtbar bleiben. Text in `LICENSE`, Hinweis in der README und auf der Über-Seite.

## [0.15.1] – 2026-12-13

### Behoben
- Hilfe: Über „Hilfe“ in der Navigation geöffnet, führten die Links zu den Themen auf eine 404-Seite. „Hilfe“ öffnet jetzt das Inhaltsverzeichnis unter `/hilfe/README.md`, Links werden immer relativ zur angezeigten Seite aufgelöst.

## [0.15.0] – 2026-12-13

### Neu
- **E-Mail-Benachrichtigung** (Einstellungen → E-Mail-Benachrichtigung): SMTP mit STARTTLS, TLS oder ohne Verschlüsselung, Passwort verschlüsselt gespeichert, Testmail.
- Mails bei Fehlern (höchstens einmal am Tag je Zertifikat bzw. Zuweisung, dazu Entwarnung, sobald es wieder klappt), auf Wunsch bei Erfolg und vor Ablauf (Schwellen frei wählbar, Standard 14, 7 und 1 Tag).
- Empfänger: eingetragene Adressen und auf Wunsch alle aktiven Administratoren mit E-Mail-Adresse.
- **Je Zertifikat übersteuerbar:** jedes Ereignis auf Standard, Ein oder Aus, dazu eigene Empfänger.
- Mails gehen nur für Läufe im Hintergrund raus, nie für Trockenläufe. Versandfehler stehen im Protokoll und beeinflussen weder Erneuerung noch Verteilung.

## [0.14.0] – 2026-12-13

### Neu
- **Benutzerverwaltung** (nur Administratoren, Seite „Benutzer“): persönliche Konten mit Anzeigename, E-Mail-Adresse und Rolle anlegen, bearbeiten, deaktivieren, löschen; Passwort neu setzen, entsperren, Zwei-Faktor-Anmeldung zurücksetzen. Es bleibt immer mindestens ein aktiver Administrator.
- **Rollen:** Administrator (alles), Bediener (Zertifikate, Ziele, DNS, Zuweisungen, Verteilen; keine Benutzer und Einstellungen), Nur lesen (nichts ändern, keine privaten Schlüssel herunterladen).
- **Zwei-Faktor-Anmeldung (TOTP)** unter „Mein Konto“: Einrichtung per QR-Code, zehn Wiederherstellungscodes (einmalig angezeigt, nur als Hash gespeichert), neue Codes erzeugen, abschalten. Jeder Code gilt nur einmal, falsche Codes zählen als Fehlversuche.
- Neue Einstellung „Zwei-Faktor-Anmeldung“: freiwillig, Pflicht für Administratoren oder Pflicht für alle. Bis zur Einrichtung ist nur „Mein Konto“ erreichbar.
- „Mein Konto“ mit Profil (Anzeigename, E-Mail-Adresse); das Benutzermenü zeigt Name und Rolle.
- Kommandozeile: `certpilot 2fa-zuruecksetzen NAME` für den Notfall.

### Geändert
- Bestehende Benutzer und auf der Kommandozeile angelegte Benutzer sind Administratoren.
- Einstellungen ändern dürfen nur Administratoren.
- Synology DSM: Die TOTP-Berechnung liegt jetzt im Kern (`core/totp.py`) und wird von Modul und Anmeldung gemeinsam genutzt.

## [0.13.0] – 2026-12-13

### Neu
- **Zielmodul Synology DSM:** bringt das Zertifikat über die Web-API von DSM auf eine Synology-NAS. Es wird mit Kette als neues Zertifikat importiert („CertPilot: <Name> bis <Datum>“), auf Wunsch als Standardzertifikat, und übernimmt die Dienste des bisherigen Zertifikats (Standardzertifikat oder per Beschreibung gewählt), auf Wunsch nur bestimmte Dienste.
- Bei Erneuerungen übernimmt das neue Zertifikat die Dienste vom vorherigen CertPilot-Zertifikat; ältere ohne Dienste werden gelöscht. Fremde Zertifikate bleiben auf der NAS.
- Prüfung der Zuordnung und per TLS, Trockenlauf, Rücksprung (Dienste und Standardzertifikat zurück, neues Zertifikat löschen), Aufräumen beim Löschen der Zuweisung.
- Benutzer und Passwort gehen nur an eine NAS mit bekanntem Zertifikat (Fingerprint beim ersten Verbindungstest gespeichert oder von CertPilot verteilt) oder regulär gültigem Zertifikat.
- Optional Zwei-Faktor-Authentifizierung über ein hinterlegtes TOTP-Geheimnis.
- Doku-Seite [Synology DSM](module/synology.md).

### Geändert
- Securepoint UTM: Ein Dienst, der nicht läuft, wird ohne Warnton gemeldet („Nicht gestartet (Zertifikat ist eingetragen)“). Das Zertifikat lässt sich so schon für später hinterlegen, z. B. für einen noch ungenutzten Reverse-Proxy.

## [0.12.1] – 2026-12-13

### Behoben
- Securepoint UTM: Lässt sich ein Dienst nicht neu starten, weil er auf der UTM nicht läuft (z. B. ein ungenutzter Reverse-Proxy), bricht die Verteilung nicht mehr ab. Der Dienst steht als Hinweis in Meldung und Einzelschritten, die übrigen Dienste werden neu gestartet und die Konfiguration gespeichert.
- Securepoint UTM: Der Rücksprung arbeitet alle Schritte ab, auch wenn einer davon fehlschlägt, und listet die Fehler am Ende auf.
- Lange Werte (z. B. Fingerabdrücke) im Ergebnis eines Verbindungstests ragen nicht mehr über die Karte hinaus.

## [0.12.0] – 2026-12-13

### Neu
- **Zielmodul Securepoint UTM:** importiert das Zertifikat per SSH auf die UTM und weist es den angehakten Diensten zu: Weboberfläche (Admin- und User-Interface), Mailrelay, Reverse-Proxy (global), Clientless VPN, Captive Portal. Fehlende Zwischenzertifikate werden mit importiert, ein schon vorhandenes Zertifikat wird wiederverwendet.
- Danach startet CertPilot die betroffenen Dienste neu (Weboberfläche zuletzt), speichert die Konfiguration und prüft, ob die Dienste das neue Zertifikat benutzen; ist die Weboberfläche gewählt, zusätzlich per TLS.
- Trockenlauf, Rücksprung auf die vorherigen Zertifikate, Aufräumen alter CertPilot-Zertifikate, die kein Dienst mehr nutzt. Fremde Zertifikate bleiben unangetastet.
- Anmeldung mit eigenem Admin-Benutzer und Passwort (auch per „keyboard-interactive“) oder als root mit dem SSH-Schlüssel von CertPilot.
- Der Verbindungstest zeigt Firmware und für jeden Dienst das Zertifikat, das er gerade benutzt.
- Doku-Seite [Securepoint UTM](module/securepoint.md) mit Einrichtung des Benutzers und Absicherung.

## [0.11.0] – 2026-12-12

### Neu
- **Der sudo-Haken steuert alles:** „Befehle mit sudo ausführen“ gibt es jetzt bei allen SSH-Zielen, auch beim Linux-Server. In Befehlsfeldern steht nur noch der Befehl selbst; CertPilot setzt `sudo -n` je nach Haken davor oder entfernt es. Ohne sudo springt der Benutzer im Formular sofort auf `root`, mit sudo zurück auf `certpilot`.
- **Einrichtungsskript live:** Das Skript unter „Server einrichten“ wird bei jeder Änderung im Formular neu erzeugt, auch schon beim Anlegen eines Ziels vor dem Speichern. Probleme (z. B. ohne sudo, aber nicht root) stehen direkt darüber.
- Mit root als Benutzer prüft das Skript, ob der SSH-Server die Anmeldung als root erlaubt.

### Geändert
- Apache und nginx: Ohne sudo lässt sich ein Ziel nur mit Benutzer `root` speichern.
- Linux-Server: Vorhandene Ziele haben den Haken an. Befehle, die bisher ohne `sudo -n` eingetragen waren, laufen damit künftig mit sudo; wer das nicht will, schaltet den Haken aus.
- Fehlt ein Ja/Nein-Feld ganz in einer Anfrage an die API, gilt sein Standardwert.

## [0.10.1] – 2026-12-12

### Behoben
- SSH-Ziele: Befehle in `/usr/sbin` (z. B. `apache2ctl`, `nginx`, `postfix`) wurden bei Anmeldung als normaler Benutzer nicht gefunden. Der Suchpfad wird jetzt um `/usr/local/sbin`, `/usr/sbin` und `/sbin` ergänzt.

### Geändert
- Schlägt beim Verbindungstest ein Befehl ohne sudo fehl, erklärt ein Hinweis, dass sudo oder root nötig ist.
- Das Einrichtungsskript wird auf der Seite des Ziels umbrochen angezeigt (kein seitliches Scrollen mehr, z. B. auf dem iPad).
- Bei einer Zeitüberschreitung der SSH-Verbindung nennt die Meldung die üblichen Ursachen (Erreichbarkeit, Firewall).

## [0.10.0] – 2026-12-12

### Neu
- **Einrichtungsskript für SSH-Ziele:** Die Seite eines Linux-, Apache- oder nginx-Ziels zeigt unter „Server einrichten“ ein Skript zum Kopieren. Als root auf dem Server eingefügt, legt es den Benutzer an, trägt den SSH-Schlüssel von CertPilot ein, legt `/etc/ssl/certpilot` an, nimmt den Benutzer in die nötigen Gruppen auf und schreibt eine geprüfte sudo-Regel genau für die Befehle, die CertPilot mit sudo aufruft. Am Ende zeigt es die Server-Schlüssel und „✔ CertPilot: Server eingerichtet.“ Mehrfach ausführbar.
- Ohne „Befehle mit sudo ausführen“ kommt das Skript ganz ohne sudo aus und weist darauf hin, wenn der Benutzer dann nicht root ist.

### Geändert
- Anleitungen für Linux-Server, Apache und nginx beginnen jetzt mit dem Skript; die Einrichtung von Hand steht weiter darunter.

## [0.9.0] – 2026-12-12

### Neu
- **Zielordner werden automatisch angelegt:** SSH-Ziele (Linux-Server, Apache, nginx) legen einen fehlenden Zielordner beim Verteilen selbst an (Rechte 750, mit der Gruppe aus der Zuweisung). Auf dem Server muss nur noch einmal der Grundordner, z. B. `/etc/ssl/certpilot`, angelegt werden. Der Trockenlauf zeigt, welche Ordner angelegt würden; beim Rücksprung werden neu angelegte Ordner wieder entfernt.
- **Löschen mit Rückfrage zu den Dateien:** Beim Löschen einer Zuweisung, eines Ziels oder eines Zertifikats fragt CertPilot, ob die Dateien auf den Zielen mit gelöscht werden sollen. Entfernt werden nur die eigenen Dateien und der dadurch leere Zielordner; fremde Dateien bleiben liegen. Schlägt das Entfernen fehl, wird nichts gelöscht.
- Neue Methode `cleanup()` für Zielmodule (SSH-Ziele, Lokaler Export).

### Geändert
- Ein Ziel kann jetzt samt seinen Zuweisungen gelöscht werden. Der Arbeitsordner des Ziels (Sicherungen, bekannte Server-Schlüssel) wird dabei entfernt.
- Löschen über die API antwortet mit 200 und meldet, was auf den Zielen entfernt wurde.

## [0.8.0] – 2026-12-12

### Neu
- **Neue Weboberfläche** mit React, Tailwind CSS und shadcn/ui: Navigation links in Gruppen, einklappbar, auf dem Handy als Menü. Akzentfarbe Petrol, eigenes Logo.
- **Darstellung** Hell, Dunkel oder System, im Benutzermenü.
- Seite **Über CertPilot**: Version, Urheberrecht, alle verwendeten Open-Source-Bausteine mit Version und Lizenz, die gefundenen Module dieser Installation.
- Seite **Mein Konto** (Passwort ändern) im Benutzermenü.
- **JSON-API** unter `/api` für alle Funktionen der Oberfläche.

### Geändert
- Die Oberfläche wird beim Image-Bau in einer eigenen Stufe mit Node 22 gebaut. Der Image-Bau braucht dafür Zugriff auf `registry.npmjs.org`; im fertigen Image ist kein Node enthalten.
- CSRF-Schutz über den Header `X-CertPilot-Request` und Prüfung des `Origin` statt Formular-Token. Content-Security-Policy erlaubt nur noch eigene Skripte.
- Eingabefehler werden direkt am betroffenen Feld angezeigt.
- „Module“ steht wieder direkt in der Navigation, „Passwort ändern“ heißt jetzt „Mein Konto“.

### Entfernt
- Die bisherige Oberfläche mit serverseitigen Vorlagen und die Abhängigkeit Jinja2.

## [0.7.0] – 2026-12-12

### Neu
- **Zuweisungen:** Zertifikat → Ziel mit eigenen Einstellungen je Kombination (Format, Ordner, Prüfadresse …). Trockenlauf, „Jetzt verteilen“, Verlauf mit Einzelschritten.
- **Verteilung** mit Prüfung und automatischem Rückgängigmachen bei Fehlern. Neue Versionen werden automatisch verteilt; der Planer holt fehlgeschlagene oder ausstehende Verteilungen stündlich nach.
- Zielmodule **Linux-Server (SSH)**, **Apache (SSH)** und **nginx (SSH)**: atomares Schreiben per SFTP, Sicherung der alten Dateien, Konfigurationstest vor dem Neuladen, TLS-Prüfung per Fingerprint.
- Eigener **SSH-Schlüssel** (Ed25519) je Installation, verschlüsselt gespeichert, angezeigt unter Einstellungen und bei jedem SSH-Ziel. Server-Schlüssel werden beim Verbindungstest gelernt und danach erzwungen.
- Doku-Seiten [Linux-Server](module/linux-ssh.md), [Apache](module/apache.md), [nginx](module/nginx.md).
- Datenbank-Migration 0005 (Tabellen `assignments`, `deployments`).
- Neue Abhängigkeit Paramiko (SSH).

### Geändert
- Ein Ziel mit Zuweisungen kann nicht gelöscht werden.
- „Erste Schritte“ erkennt angelegte Zuweisungen.

## [0.6.0] – 2026-12-12

### Neu
- Seite **Zertifikate**: Zertifikate anlegen (Domains, DNS-Zugang, Schlüsseltyp), über lego bei Let's Encrypt ausstellen, Versionen ansehen, löschen.
- **Automatische Erneuerung:** Der Planer prüft stündlich und erneuert bei Ablauf (Einstellung „Erneuern ab … Tagen“), geänderten Domains oder gewechselter Let's-Encrypt-Umgebung. Nach einem Fehler neuer Versuch frühestens nach 6 Stunden.
- **Import** von Zertifikaten (PEM, DER, Fullchain, PKCS#12/PFX, auch mit passwortgeschütztem Schlüssel), neue Versionen für importierte Zertifikate.
- **Herunterladen** in allen Formaten der Formatbibliothek (Download wird protokolliert).
- Jede Version zusätzlich als Dateien unter `certs/<ordner>/` (Rechte 700/600), Verweis `aktuell` auf die neueste.
- Übersicht zeigt alle Zertifikate mit Restlaufzeit; „Erste Schritte“ erkennt angelegte Zertifikate.
- Vollständige lego-Ausgabe je Lauf unter `logs/lego/`.
- Doku-Seite [Zertifikate](zertifikate.md).
- Datenbank-Migration 0004 (Tabellen `certificates`, `certificate_versions`).

### Geändert
- Ein DNS-Zugang, den noch ein Zertifikat verwendet, kann nicht gelöscht werden.

## [0.5.0] – 2026-12-12

### Neu
- Seite **Einstellungen**: E-Mail-Adresse für Let's Encrypt, Let's-Encrypt-Umgebung (Test/Produktion), Erneuerungszeitpunkt.
- **Hilfe** in der Oberfläche: Die Dokumentation wird direkt angezeigt, jedes Modulformular verlinkt seine Anleitung.
- **Erste Schritte** auf der Übersicht: Checkliste, was noch einzurichten ist.
- Datenbank-Migration 0003 (Tabelle `app_settings`).

### Geändert
- Navigation: „Module“ und „Passwort ändern“ sind jetzt über die Einstellungen erreichbar.

## [0.4.0] – 2026-12-12

### Neu
- **Modulsystem:** Basisklassen für DNS- und Zielmodule, automatische Erkennung neuer Modulordner, Fehler in Modulen werden angezeigt statt CertPilot anzuhalten.
- Formulare werden aus den Feldbeschreibungen der Module erzeugt. Geheime Felder werden einzeln verschlüsselt gespeichert und nie angezeigt.
- Seiten **Ziele**, **DNS-Zugänge** (anlegen, bearbeiten, löschen, Verbindung testen) und **Module**.
- DNS-Module **IONOS** und **OVHcloud** mit Verbindungstest.
- Zielmodul **Lokaler Export** mit Trockenlauf, Prüfung und Rücksprung.
- Formatbibliothek: PEM einzeln, PEM Fullchain, PEM kombiniert, PKCS#12/PFX (modern und kompatibel), DER.
- Vorlagenmodule für DNS und Ziele, Anleitung „Neues Modul schreiben“.
- Doku-Seiten für IONOS, OVH und Lokaler Export.
- Datenbank-Migration 0002 (Tabelle `module_instances`).

## [0.3.0] – 2026-12-12

### Geändert
- **Nur noch HTTPS.** Die Oberfläche ist ausschließlich per HTTPS erreichbar, es gibt keinen HTTP-Port mehr. Der Port im Container ist jetzt 8443, der Standardwert für `CERTPILOT_PORT` ebenfalls 8443.
- Das Anmelde-Cookie ist immer `Secure`; die Einstellung `CERTPILOT_COOKIE_SECURE` entfällt.

### Neu
- Selbstsigniertes HTTPS-Zertifikat für die Oberfläche, wird beim ersten Start erzeugt und automatisch erneuert. Fingerprint im Log und auf der Übersicht.
- Neue Einstellung `CERTPILOT_UI_HOSTNAMES` (Namen und IPs für das Zertifikat der Oberfläche).
- Sicherheits-Header (Content-Security-Policy, X-Frame-Options u. a.) für alle Seiten.

### Update von 0.2.0
- In der `.env` `CERTPILOT_UI_HOSTNAMES` ergänzen (siehe `.env.example`). Der Aufruf ändert sich von `http://` auf `https://`; `CERTPILOT_PORT` kann bleiben.

## [0.2.0] – 2026-12-12

### Neu
- Anmeldung an der Weboberfläche: Argon2id-Passwörter, Sperre nach 5 Fehlversuchen, Sitzungen in der Datenbank, CSRF-Schutz für alle Formulare.
- Seiten „Übersicht“, „Protokoll“ und „Passwort ändern“.
- Ereignisprotokoll in der Datenbank (Anmeldungen, Abmeldungen, Benutzer- und Passwortänderungen).
- Verschlüsselung für Zugangsdaten (AES-256-GCM, Schlüssel aus `CERTPILOT_SECRET_KEY`), Grundlage für DNS- und Zielmodule.
- Datenbank-Migrationen mit Alembic, werden beim Containerstart automatisch ausgeführt. Neue Statusprüfung „Datenbankschema“.
- Kommandozeile im Container: `certpilot benutzer-anlegen`, `certpilot passwort-setzen`, `certpilot migrate`.
- Neue Einstellungen `CERTPILOT_SESSION_HOURS` und `CERTPILOT_COOKIE_SECURE` (ab 0.3.0 entfallen).
- Statusprüfung meldet Datenordner, die nicht dem Benutzer der App gehören.

### Geändert
- Installation, Update, Sicherung und Wiederherstellung kommen ohne `sudo` aus und funktionieren unverändert als `root` oder als `certpilot`. Datenordner und `.env` werden direkt mit Eigentümer `certpilot` angelegt.
- Vollständige Sicherungen landen in `/home/certpilot/backups/`.
- Zugriff auf das Repository über einen Deploy-Key (SSH, nur lesend) statt über HTTPS.

## [0.1.0] – 2026-12-12

### Neu
- Grundgerüst des Projekts: Container-Image (Python 3.13, lego 4.35.2), docker-compose mit PostgreSQL 18.
- Ablage ausschließlich in Bind-Mounts unter `/home/certpilot`, keine Docker-Volumes.
- `.env.example` mit allen Einstellungen und Platzhaltern.
- Statusseite (`/`) und Healthcheck (`/health`): prüfen Datenbank, lego, Hauptschlüssel sowie Rechte der Ordner `data`, `certs` und `logs`.
- Dokumentation: Überblick, Installation und Update, Architektur, Bedienung.
