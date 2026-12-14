# Zielmodul: Linux-Server (SSH)

Modul: `linux_ssh`

Kopiert die Dateien eines Zertifikats per SSH auf einen beliebigen
Linux-Server und führt danach frei wählbare Befehle aus (z. B. einen Dienst
neu laden). Für alles, was Zertifikate aus Dateien liest: Postfix, Dovecot,
Proxmox, HAProxy, eigene Anwendungen …

Für **Apache** und **nginx** gibt es eigene Module mit passenden
Voreinstellungen: [Apache](apache.md), [nginx](nginx.md). Sie funktionieren
genauso. Diese Seite beschreibt alles Gemeinsame.

## So funktioniert es

- CertPilot meldet sich mit **seinem eigenen SSH-Schlüssel** an (Ed25519). Der Schlüssel wird beim ersten Bedarf erzeugt, der private Teil liegt verschlüsselt in der Datenbank. Den öffentlichen Teil zeigen **Einstellungen → SSH-Schlüssel** und jedes Formular eines SSH-Ziels an.
- Beim ersten **Verbindung testen** merkt sich CertPilot den **Server-Schlüssel** (wie `ssh` beim ersten Verbinden). Ändert er sich später, verweigert CertPilot jede Verbindung.
- Jede Verteilung:
  1. sichert die vorhandenen Dateien (lokal in CertPilot, unter `data/module/target/<nr>/sicherungen/`),
  2. legt den Zielordner an, falls es ihn noch nicht gibt (Rechte 750, mit der Gruppe aus der Zuweisung, falls angegeben),
  3. schreibt die neuen Dateien atomar (erst unter einem temporären Namen, dann umbenennen),
  4. führt den Prüfbefehl und den Befehl nach dem Verteilen aus,
  5. prüft: liegen die Dateien richtig, und liefert der Dienst per TLS das neue Zertifikat aus?
  6. Schlägt Schritt 4 oder 5 fehl, werden die alten Dateien zurückgeschrieben und neu angelegte Ordner wieder entfernt. Wurde der Dienst schon neu geladen, wird er noch einmal geladen.
- **Trockenlauf:** prüft die Verbindung, ob der Zielordner beschreibbar ist bzw. angelegt werden darf, und führt den Prüfbefehl aus. Verändert nichts.
- **Löschen:** Beim Löschen einer Zuweisung, eines Ziels oder eines Zertifikats fragt CertPilot, ob die Dateien auf dem Server mit gelöscht werden sollen (siehe [unten](#zuweisung-oder-ziel-löschen)).

## Einrichtung

1. **Ziele → Ziel hinzufügen → Linux-Server (SSH)**: Name, Server, Port, Benutzer und **Befehle mit sudo ausführen**:
   - **Mit sudo** (Standard): CertPilot meldet sich als eigener Benutzer `certpilot` an und stellt `sudo -n` vor jeden Befehl.
   - **Ohne sudo** (es gibt auf dem Server kein sudo): Haken aus. Der Benutzer springt dabei auf `root`, die Befehle laufen direkt.

   Neben dem Formular steht unter **Server einrichten** das passende Skript. Es ändert sich sofort mit jeder Eingabe, auch schon vor dem Speichern. **Speichern.**
2. Unter **Server einrichten** das Skript **kopieren**, per SSH als **root** auf dem Zielserver anmelden und das Skript in die Shell einfügen. Es
   - legt den Benutzer an (außer bei root; bei root prüft es, ob der SSH-Server die Anmeldung als root mit Schlüssel erlaubt),
   - trägt den SSH-Schlüssel von CertPilot in `~/.ssh/authorized_keys` ein,
   - legt den Grundordner `/etc/ssl/certpilot` an (die Unterordner je Zuweisung legt CertPilot beim Verteilen selbst an) und fehlende Zielordner außerhalb davon,
   - nimmt den Benutzer in die Gruppen für Schlüsseldateien auf, die in Zuweisungen eingetragen sind,
   - **mit sudo:** schreibt eine **sudo-Regel genau für die Befehle**, die CertPilot mit `sudo -n` aufruft (Datei `/etc/sudoers.d/certpilot-<modul>`, vorher mit `visudo` geprüft),
   - **ohne sudo:** fasst sudo nicht an und braucht es auch nicht,
   - zeigt die Fingerabdrücke der Server-Schlüssel und endet mit **„✔ CertPilot: Server eingerichtet.“**

   Das Skript läuft in einer eigenen Subshell: Bei einem Fehler bricht nur das Skript ab („✘ … fehlgeschlagen“), nicht die SSH-Sitzung. Es kann gefahrlos mehrfach laufen. Nach neuen Zuweisungen mit Befehlen (mit sudo) einfach erneut einfügen.
3. **Verbindung testen.** Beim ersten Mal steht dort „Server-Schlüssel: SHA256:… (neu gespeichert)“. Diesen Wert mit der Ausgabe des Skripts vergleichen. Stimmt er nicht überein, das Ziel löschen und der Sache nachgehen.
4. Beim **Zertifikat** → **Zuweisung hinzufügen** → Ziel wählen → Felder ausfüllen (siehe unten), **Speichern**. Befehle ohne `sudo` eintragen, z. B. `systemctl reload postfix`; ob `sudo -n` davor kommt, entscheidet der Haken beim Ziel. Mit sudo danach das Skript von der Seite des Ziels noch einmal ausführen, damit die sudo-Regel die neuen Befehle kennt.
   Prüfbefehl und Befehl nach dem Verteilen setzt und ändert nur ein Administrator. Bediener können Zuweisungen ohne Befehle anlegen und bei bestehenden Zuweisungen alles außer den Befehlen ändern.
5. **Trockenlauf**, dann **Jetzt verteilen**. Danach verteilt CertPilot jede neue Version automatisch.
6. Erst jetzt den Dienst auf die Dateien umstellen (z. B. in der Postfix-Konfiguration auf `/etc/ssl/certpilot/example.org/fullchain.pem` und `privkey.pem` verweisen) und einmal neu verteilen.

**Wie der Haken die Befehle ändert:** Mit sudo wird aus `postfix check &&
systemctl reload postfix` automatisch `sudo -n postfix check && sudo -n
systemctl reload postfix`, ohne sudo wird ein von Hand eingetragenes `sudo`
wieder entfernt. Befehle mit Klammern, Anführungszeichen oder `$` bleiben
unverändert; dort `sudo -n` bei Bedarf selbst eintragen (das Skript weist
darauf hin). Ohne sudo als normaler Benutzer (nicht root) laufen die Befehle
mit dessen Rechten; das passt nur, wenn er sie wirklich ausführen darf.

### Einrichtung von Hand

Wer das Skript nicht verwenden möchte, als root auf dem Zielserver:

```sh
useradd -m -s /bin/bash certpilot && install -d -o certpilot -g certpilot -m 750 /etc/ssl/certpilot
```

Schlüssel aus **Einstellungen → SSH-Schlüssel** zwischen die Anführungszeichen setzen:

```sh
install -d -o certpilot -g certpilot -m 700 /home/certpilot/.ssh && echo 'ssh-ed25519 AAAA… certpilot' >> /home/certpilot/.ssh/authorized_keys && chown certpilot: /home/certpilot/.ssh/authorized_keys && chmod 600 /home/certpilot/.ssh/authorized_keys
```

sudo nur für die nötigen Befehle, Beispiel Postfix:

```sh
echo 'certpilot ALL=(root) NOPASSWD: /usr/sbin/postfix check, /usr/bin/systemctl reload postfix' > /etc/sudoers.d/certpilot && chmod 440 /etc/sudoers.d/certpilot && visudo -cf /etc/sudoers.d/certpilot
```

sudo erlaubt damit genau diese Befehle mit genau diesen Argumenten. CertPilot
ruft sudo mit `-n` auf: Fehlt eine Regel, scheitert der Befehl sofort, statt
auf ein Passwort zu warten. Server-Schlüssel zum Vergleichen:

```sh
for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "$f"; done
```

## Konfigurationsfelder

**Ziel (je Server)**

| Feld | Bedeutung |
|---|---|
| Server | DNS-Name oder IP-Adresse |
| SSH-Port | Standard 22 |
| Benutzer | Standard `certpilot`, ohne sudo `root` |
| Befehle mit sudo ausführen | An: `sudo -n` vor jedem Befehl, sudo-Regel im Skript. Aus: Befehle laufen direkt (kein sudo auf dem Server nötig). |

**Zuweisung (je Zertifikat und Server)**

| Feld | Bedeutung |
|---|---|
| Format | Welche Dateien entstehen, z. B. *PEM: Zertifikat mit Kette + Schlüssel* → `fullchain.pem` und `privkey.pem`. Alle Formate: Einstellungen → Module. |
| Zielordner | Absoluter Pfad, z. B. `/etc/ssl/certpilot/example.org`. Fehlt er, legt CertPilot ihn beim Verteilen an; dafür muss der übergeordnete Ordner für den Benutzer beschreibbar sein. |
| Präfix für Dateinamen | Optional, z. B. `example-org_` → `example-org_fullchain.pem`. So passen mehrere Zertifikate in einen Ordner. |
| Gruppe für Schlüsseldateien | Optional. Dateien mit privatem Schlüssel bekommen diese Gruppe und Rechte 640, sonst 600. Andere Dateien bekommen 644. Der Benutzer muss Mitglied der Gruppe sein. |
| PFX-Passwort, PFX: alte Verschlüsselung | Nur für das Format PKCS#12. |
| Prüfbefehl | Optional. Darf nichts verändern (läuft auch im Trockenlauf), z. B. `postfix check`. |
| Befehl nach dem Verteilen | Optional, z. B. `systemctl reload postfix`. |
| Prüfen: Adresse / Port | Wo CertPilot per TLS prüft, z. B. `mail.example.org` und `25`. Leer: nur die Dateien werden verglichen. |
| Prüfen: Protokoll | *Automatisch nach Port* (Standard): STARTTLS bei 25 und 587 (SMTP), 143 (IMAP), 110 (POP3) und 21 (FTP), sonst TLS direkt. Abweichende Ports (z. B. SMTP auf 2525) hier fest einstellen. |
| Prüfen: Servername (SNI) | Nur nötig, wenn als Adresse eine IP steht oder der Server mehrere Namen bedient. |
| Automatisch verteilen | An: jede neue Version wird sofort verteilt. Aus: nur über „Jetzt verteilen“. |

Die TLS-Prüfung vergleicht den SHA-256-Fingerabdruck. Die Vertrauenskette prüft
sie bewusst nicht, damit auch Testzertifikate geprüft werden können. Dienste
mit STARTTLS (SMTP, IMAP, POP3, FTP) prüft CertPilot ebenfalls: Es verbindet
sich erst unverschlüsselt, schaltet dann auf TLS um und liest das Zertifikat.
Ein Postfix lässt sich so direkt auf Port 25 prüfen. Für die ganze
STARTTLS-Aushandlung gibt es höchstens 30 Sekunden und 100 Antwortzeilen;
ein Server, der zu langsam oder endlos antwortet, gilt als Fehler.

Ohne TLS-Prüfung vergleicht CertPilot die Dateien auf dem Server mit dem
verteilten Stand. PKCS#12/PFX-Dateien sehen bei jedem Erzeugen anders aus
(zufälliges Salz); sie werden deshalb geöffnet und nach Inhalt verglichen
(Zertifikat, Kette, Schlüssel).

Bricht die Verbindung beim Prüf- oder Neuladebefehl ab, nachdem die Dateien
schon geschrieben sind, springt CertPilot trotzdem auf die vorherigen Dateien
zurück.

## Zuweisung oder Ziel löschen

Beim Löschen einer **Zuweisung**, eines **Ziels** (mit allen seinen
Zuweisungen) oder eines **Zertifikats** fragt CertPilot nach:

- **Dateien behalten:** Nur in CertPilot löschen, auf dem Server bleibt alles, wie es ist.
- **Auch Dateien löschen:** CertPilot meldet sich am Server an und entfernt die Dateien, die es selbst geschrieben hat (Format und Präfix der Zuweisung), dazu liegen gebliebene temporäre Dateien. Ist der Zielordner danach leer, wird er ebenfalls entfernt. Fremde Dateien und übergeordnete Ordner bleiben unangetastet; was liegen bleibt, steht im Protokoll.

Der Dienst wird dabei **nicht** neu geladen. Verweist zum Beispiel Apache
noch auf die Dateien, vorher die Konfiguration anpassen, sonst scheitert das
nächste Neuladen. Ist der Server nicht erreichbar, wird nichts gelöscht; dann
entweder später erneut versuchen oder **Dateien behalten** wählen.

## Fehlerbehebung

| Meldung | Ursache und Lösung |
|---|---|
| `Anmeldung als certpilot an … abgelehnt` | Schlüssel nicht (richtig) in `~certpilot/.ssh/authorized_keys`. Rechte prüfen: `.ssh` 700, `authorized_keys` 600, beides gehört `certpilot`. Auf dem Server zeigt `journalctl -u ssh -n 20` den Grund. |
| `Der Server-Schlüssel von … ist noch unbekannt` | Beim Ziel zuerst **Verbindung testen**. |
| `Der Server-Schlüssel von … hat sich geändert!` | Server neu installiert? Dann die genannte `known_hosts`-Datei auf dem Docker-Host löschen und erneut **Verbindung testen** (Fingerabdruck vergleichen). Sonst: nicht verbinden, Ursache klären. |
| `… antwortet nicht (Zeitüberschreitung)` / `Keine Verbindung` | Netzproblem, nicht die Anmeldung. Vom Docker-Host prüfen: `timeout 5 bash -c '</dev/tcp/SERVER/22' && echo offen \|\| echo zu`. Ist es zu: Firewall des Zielservers (`ufw status`, `nft list ruleset`), Routing oder `ListenAddress` in `/etc/ssh/sshd_config` prüfen. Ist es vom Host offen, aber nicht aus dem Container, liegt es am Docker-Netz (z. B. überschneidende Adressbereiche). |
| `Ordner … konnte nicht angelegt werden: keine Schreibrechte in …` bzw. `… darf certpilot keine Ordner anlegen` | Den Zielordner unter `/etc/ssl/certpilot` wählen oder Eigentümer des Grundordners setzen (Einrichtungsskript erneut ausführen). |
| `Ordner … ist nicht beschreibbar` | Der Ordner gibt es schon, gehört aber nicht dem Benutzer: `chown certpilot: <Ordner>`. |
| `Konfigurationstest: FEHLER` mit `Kommando nicht gefunden` oder `Permission denied`, ohne sudo | Der Befehl läuft als normaler Benutzer und darf das nicht. „Befehle mit sudo ausführen“ einschalten (wenn sudo installiert ist) oder als `root` anmelden, speichern und das Einrichtungsskript erneut ausführen. Programme in `/usr/sbin` findet CertPilot seit 0.10.1 auch ohne root. |
| `sudo: a password is required` | Die sudo-Regel fehlt oder passt nicht genau zum Befehl. `sudo -l -U certpilot` zeigt, was erlaubt ist. Befehl und Argumente müssen exakt übereinstimmen. |
| `Prüfbefehl fehlgeschlagen` | Ausgabe steht in den Einzelschritten. Die alten Dateien wurden wiederhergestellt. |
| `Prüfung fehlgeschlagen: … liefert ein anderes Zertifikat aus` | Der Dienst verweist noch nicht auf die Dateien von CertPilot, oder Adresse/Servername zeigen auf einen anderen Dienst. |
| `keine TLS-Verbindung` | Prüf-Adresse/Port falsch, oder der Docker-Host erreicht den Dienst nicht. |
