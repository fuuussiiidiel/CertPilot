# Zielmodul: Apache (SSH)

Modul: `apache`

Bringt ein Zertifikat per SSH auf einen Apache-Server, testet die
Konfiguration und lädt Apache neu. Danach prüft CertPilot per TLS, ob Apache
das neue Zertifikat ausliefert.

Technisch ist es das Modul [Linux-Server (SSH)](linux-ssh.md) mit festen
Befehlen. Ablauf, Felder einer Zuweisung und Fehlerbehebung stehen dort.
Hier nur das Apache-Spezifische.

**Sicherheitsnetz:** Vor dem Neuladen läuft immer `apache2ctl configtest`.
Schlägt der Test fehl (Syntaxfehler, Datei fehlt …), wird Apache **nicht**
neu geladen, und die alten Dateien werden wiederhergestellt.

## Einrichtung

1. **Ziele → Ziel hinzufügen → Apache (SSH)**: Name, Server, Benutzer `certpilot`. Die Befehle für Debian/Ubuntu sind voreingestellt; für RHEL/Alma/Rocky `apachectl configtest` und `systemctl reload httpd` eintragen.
   - **Befehle mit sudo ausführen** an (Standard): CertPilot meldet sich als `certpilot` an und darf per sudo genau die beiden Befehle ausführen.
   - Gibt es auf dem Server **kein sudo**: Haken aus. Der Benutzer springt dabei auf `root` (ohne sudo kann nur root Apache testen und neu laden; anders lässt CertPilot nicht speichern).
   - Das Skript unter **Server einrichten** passt sich sofort an, auch schon vor dem Speichern.
2. Auf der Seite des Ziels unter **Server einrichten** das Skript **kopieren** und als root auf dem Apache-Server in die Shell einfügen (was es tut: [Linux-Server – Einrichtung](linux-ssh.md#einrichtung)). Mit sudo erzeugt es die Regel für genau `apache2ctl configtest` und `systemctl reload apache2` (Pfade sucht es auf dem Server selbst), ohne sudo nur Schlüssel und Ordner. Am Ende steht „✔ CertPilot: Server eingerichtet.“
3. **Verbindung testen**: prüft Anmeldung und Konfigurationstest. Den Server-Schlüssel mit der Ausgabe des Skripts vergleichen.
4. Beim Zertifikat **Zuweisung hinzufügen** → Apache-Ziel:
   - Format: **PEM: Zertifikat mit Kette + Schlüssel** (Standard)
   - Zielordner: z. B. `/etc/ssl/certpilot/example.com`
   - Prüfen: Adresse: eine Seite, die dieses Zertifikat nutzt, z. B. `www.example.com`, Port 443. Erreicht CertPilot den Apache intern nur über die IP: IP als Adresse und den Namen als Servername (SNI).
5. **Trockenlauf**, dann **Jetzt verteilen**. Beim ersten Mal schlägt die TLS-Prüfung erwartungsgemäß fehl, solange Apache noch auf die alten Dateien verweist. Dann:
6. In den betroffenen VirtualHosts (z. B. `/etc/apache2/sites-available/*.conf`) auf die Dateien von CertPilot umstellen:

   ```apache
   SSLCertificateFile    /etc/ssl/certpilot/example.com/fullchain.pem
   SSLCertificateKeyFile /etc/ssl/certpilot/example.com/privkey.pem
   ```

   Eine vorhandene Zeile `SSLCertificateChainFile` entfernen (die Kette steckt in `fullchain.pem`). Danach `apache2ctl configtest && systemctl reload apache2`.
7. In CertPilot noch einmal **Jetzt verteilen**. Jetzt muss alles grün sein.

Welche Dateien Apache gerade nutzt:

```sh
grep -rhiE '^\s*SSLCertificate(Key|Chain)?File' /etc/apache2/ | sort -u
```

## Konfigurationsfelder (Ziel)

| Feld | Bedeutung |
|---|---|
| Server, SSH-Port, Benutzer | wie beim [Linux-Server](linux-ssh.md#konfigurationsfelder) |
| Befehle mit sudo ausführen | Stellt `sudo -n` vor die beiden Befehle. Aus, wenn sich CertPilot als root anmeldet oder es auf dem Server kein sudo gibt. |
| Befehl: Konfiguration testen | Standard `apache2ctl configtest` |
| Befehl: Apache neu laden | Standard `systemctl reload apache2`. „reload“ beendet keine laufenden Verbindungen. |

Die beiden Befehle setzt und ändert nur ein Administrator. Bediener können das Ziel sonst bearbeiten, die Befehle bleiben dabei, wie sie sind.

Die Felder einer Zuweisung: siehe [Linux-Server](linux-ssh.md#konfigurationsfelder).
