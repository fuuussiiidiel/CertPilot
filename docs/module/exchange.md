# Zielmodul: Microsoft Exchange

Spielt ein Zertifikat auf einen Exchange-Server ein und schaltet es für die
gewählten Dienste ein: IIS (Outlook im Web, ActiveSync, EWS, Autodiscover,
MAPI über HTTP), SMTP und auf Wunsch IMAP und POP. Danach prüft CertPilot per
TLS. Auf Wunsch vergleicht es auch, ob der Reverse-Proxy vor Exchange dasselbe
Zertifikat ausliefert.

Getestet mit Exchange Server SE auf Windows Server 2019 (ein Server, keine
DAG).

## Verbindung: WinRM mit Kerberos, ohne zusätzlichen Dienst

Auf dem Exchange-Server wird **nichts installiert und kein Port zusätzlich
geöffnet**. CertPilot nutzt PowerShell-Remoting über den WinRM-Dienst, der
auf Windows Server ab 2012 eingeschaltet ist (Port 5985).

- **Nur Kerberos.** CertPilot bietet NTLM nicht an, auch nicht als Rückfall.
  Klappt Kerberos nicht, bricht die Verbindung mit einer Fehlermeldung ab.
- **Jede Nachricht ist verschlüsselt** (Kerberos-Sitzungsschlüssel, AES). Der
  Port heißt „HTTP“, über die Leitung gehen aber nur verschlüsselte Daten.
  Ohne Verschlüsselung baut CertPilot keine Verbindung auf.
- **Der Server wird geprüft.** Kerberos stellt das Ticket für den Dienst
  `HTTP/<FQDN>` aus. Nur der echte Server (sein Computerkonto) kann es
  annehmen.
- Der CertPilot-Host muss **nicht** Mitglied der Domäne sein. CertPilot
  schreibt für jede Verbindung eine eigene, kleine Kerberos-Konfiguration und
  holt das Ticket mit Benutzer und Passwort. Das Ticket liegt nur im
  Speicher.

Voraussetzungen im Netz:

| Was | Warum |
|---|---|
| Vom CertPilot-Host zum Exchange-Server: TCP 5985 | WinRM |
| Vom CertPilot-Host zu einem Domänencontroller: TCP 88 | Kerberos-Ticket holen |
| Servername (FQDN) vom CertPilot-Host aus auflösbar | Kerberos braucht den Namen, keine IP-Adresse. Sonst die IP im Feld „Verbindungsadresse“ eintragen. |
| Uhrzeit auf CertPilot-Host und Domänencontroller gleich (höchstens 5 Minuten Abweichung) | Kerberos lehnt sonst ab. NTP auf dem Docker-Host einschalten. |
| Domänencontroller per DNS auffindbar oder im Feld „Domänencontroller“ eingetragen | Kerberos sucht den DC über die SRV-Einträge der Domäne. |

## Einrichtung

### 1. Dienstkonto anlegen

Im Active Directory einen eigenen Benutzer anlegen, z. B. `certpilot`, mit
langem Zufallspasswort. „Kennwort läuft nie ab“ setzen, sonst bricht die
Verteilung irgendwann mit „Passwort abgelaufen“ ab.

Das Konto braucht zwei Rechte:

1. **Lokaler Administrator auf dem Exchange-Server.** Das ist nötig, um
   Zertifikate in den Computerspeicher zu importieren und die IIS-Bindung zu
   ändern. Auf dem Exchange-Server in einer PowerShell als Administrator:

   ```powershell
   Add-LocalGroupMember -Group Administratoren -Member 'AD\certpilot'
   ```

   (Auf englischen Systemen heißt die Gruppe `Administrators`.)

2. **Exchange-Rollengruppe „Server Management“.** Die Rollengruppe erlaubt
   die Zertifikats-Cmdlets. In der Exchange-Verwaltungsshell:

   ```powershell
   Add-RoleGroupMember 'Server Management' -Member 'AD\certpilot'
   ```

`AD` steht hier für den NetBIOS-Namen der Domäne. Domänen-Admin oder
„Organization Management“ ist nicht nötig.

### 2. WinRM prüfen

Auf dem Exchange-Server (PowerShell als Administrator):

```powershell
Get-Service WinRM
winrm enumerate winrm/config/listener
winrm get winrm/config/service/auth
```

Erwartet: Dienst „Running“, ein Listener mit `Transport = HTTP`, `Port = 5985`,
und `Kerberos = true`. Fehlt der Listener, richtet `winrm quickconfig` ihn ein.
`AllowUnencrypted` bleibt auf `false`: CertPilot verschlüsselt selbst.

### 3. Zugriff einschränken (empfohlen)

Die Windows-Firewall-Regel „Windows-Remoteverwaltung (HTTP eingehend)“ so
einschränken, dass nur der CertPilot-Host (und eure Admin-Rechner) Port 5985
erreichen:

```powershell
Set-NetFirewallRule -Name WINRM-HTTP-In-TCP -RemoteAddress 192.0.2.50
```

`192.0.2.50` durch die Adresse des Docker-Hosts ersetzen. Die Regel
`WINRM-HTTP-In-TCP-PUBLIC` gilt nur im Profil „Öffentlich“ und sollte auf
einem Server im Domänennetz nicht nötig sein.

### 4. Ziel in CertPilot anlegen

Unter **Ziele → Neues Ziel → Microsoft Exchange**:

- Server (FQDN): `exchange.ad.example.org`
- Kerberos-Realm: `AD.EXAMPLE.ORG` (leer lassen geht, wenn der Servername in der Domäne liegt)
- Benutzer: `certpilot`, Passwort

Dann **Verbindung testen**. Die Ausgabe zeigt Exchange-Version, angemeldeten
Benutzer, die aktuelle IIS-Bindung, das SMTP-Standardzertifikat und alle
Zertifikate auf dem Server.

### 5. Zertifikat: RSA-Schlüssel wählen

Exchange nutzt Zertifikate mit EC-Schlüssel (ECDSA) nur, wenn die
ECC-Unterstützung eigens eingeschaltet ist. Für Exchange beim Zertifikat in
CertPilot den Schlüsseltyp **RSA 2048** (oder größer) wählen. Mit einem
EC-Schlüssel steht bei der Verteilung ein Hinweis.

## Felder

### Ziel

| Feld | Bedeutung |
|---|---|
| Server (FQDN) | Vollständiger Name des Exchange-Servers im AD, z. B. `exchange.ad.example.org`. Keine IP, kein Alias wie `mail.example.org`. |
| Verbindungsadresse | Optional. IP-Adresse für die Verbindung, wenn der Name vom CertPilot-Host aus nicht auflösbar ist. Kerberos nutzt trotzdem den Namen. |
| WinRM-Port | Standard 5985. |
| Kerberos-Realm | AD-Domäne in Großbuchstaben, z. B. `AD.EXAMPLE.ORG`. Leer: aus dem Servernamen abgeleitet. |
| Domänencontroller | Optional, kommagetrennt, z. B. `dc1.ad.example.org, dc2.ad.example.org`. Leer: Suche per DNS. |
| Benutzer | `certpilot`, `certpilot@ad.example.org` oder `AD\certpilot`. |
| Passwort | Wird verschlüsselt gespeichert. |

### Zuweisung

| Feld | Bedeutung |
|---|---|
| Dienst IIS | HTTPS-Bindung der „Default Web Site“ (Port 443). Die „Exchange Back End“-Seite behält ihr selbstsigniertes Zertifikat. |
| Dienst SMTP | Das Zertifikat wird Standardzertifikat für SMTP (STARTTLS). |
| Dienst IMAP / POP | Nur wenn genutzt. CertPilot setzt den Zertifikatsnamen und startet die IMAP- bzw. POP3-Dienste neu. |
| IMAP/POP: Zertifikatsname | Name, unter dem IMAP/POP erreichbar sind und den das Zertifikat abdeckt, z. B. `mail.example.org`. Leer: der erste Name ohne Platzhalter. |
| Alte CertPilot-Zertifikate löschen | Entfernt ältere, von CertPilot importierte Zertifikate, die weder an IIS hängen noch SMTP-Standard sind. Das direkt vorherige Zertifikat bleibt für den Rücksprung. Fremde Zertifikate rührt CertPilot nie an. |
| Per TLS prüfen | Nach dem Verteilen HTTPS des Exchange-Servers abfragen. Adresse, Port (443) und Servername (SNI) einstellbar. |
| SMTP per STARTTLS prüfen | Zusätzlich Port 25 prüfen (siehe unten). |
| Reverse-Proxy vergleichen | Siehe nächster Abschnitt. |

## Reverse-Proxy davor

Steht ein Reverse-Proxy (z. B. Apache) vor Exchange, braucht er dasselbe
Zertifikat. Dafür gibt es zwei Zuweisungen desselben Zertifikats:

1. **Apache (SSH)** an den Proxy (siehe [Apache](apache.md)),
2. **Microsoft Exchange** an den Exchange-Server.

In der Exchange-Zuweisung den Schalter **Reverse-Proxy vergleichen**
einschalten und Adresse, Port und Servername des Proxys eintragen (z. B.
`192.0.2.10`, `443`, `mail.example.org`). Bei jeder Prüfung ruft CertPilot
dann das Zertifikat vom Proxy ab. Es muss dasselbe sein wie auf dem
Exchange-Server. Liefert der Proxy ein anderes aus (Zuweisung vergessen,
Apache nicht neu geladen, falscher VirtualHost), schlägt die Prüfung mit
„Reverse-Proxy passt nicht zum Exchange-Server“ fehl. Die regelmäßige Prüfung
meldet das dann per Mail.

Die Proxy-Zuweisung sollte vor der Exchange-Zuweisung laufen. Schlägt der
Vergleich direkt nach einer Verteilung fehl, weil der Proxy noch nicht dran
war, auf der Seite der Zuweisung später auf **Prüfen** klicken.

## SMTP und Empfangsconnectoren

Mit „Dienst SMTP“ wird das Zertifikat das Standardzertifikat für SMTP.
Welches Zertifikat Exchange auf Port 25 tatsächlich zeigt, hängt aber vom
Empfangsconnector ab: Exchange nimmt das Zertifikat, das zum FQDN des
Connectors passt, oder das in `TlsCertificateName` eingetragene. Ist der FQDN
der interne Servername, bleibt dort oft das selbstsignierte Zertifikat. Für
STARTTLS mit dem öffentlichen Zertifikat beim Connector den FQDN auf den
öffentlichen Namen setzen (z. B. `mail.example.org`) oder
`TlsCertificateName` eintragen. Erst dann „SMTP per STARTTLS prüfen“
einschalten.

## Ablauf

1. Stand lesen: Zertifikate, HTTPS-Bindung der Default Web Site,
   SMTP-Standardzertifikat, IMAP/POP-Namen.
2. Ist das Zertifikat noch nicht da (gleicher Thumbprint): als PFX mit
   zufälligem Einmalpasswort in den Computerspeicher importieren. Der
   Anzeigename ist „CertPilot <Name> bis <Datum>“. Die Zwischenzertifikate
   kommen nach „Zwischenzertifizierungsstellen“.
3. `Enable-ExchangeCertificate` für die gewählten Dienste.
4. IMAP/POP: `Set-ImapSettings`/`Set-PopSettings -X509CertificateName`,
   Dienste neu starten.
5. Kontrolle: Bindung und SMTP-Standard zeigen auf das neue Zertifikat.
6. Ältere CertPilot-Zertifikate löschen.
7. Prüfung per TLS, auf Wunsch per STARTTLS und am Reverse-Proxy.

Geht etwas schief, schaltet der **Rücksprung** die vorherigen Zertifikate
wieder für IIS und SMTP ein, setzt die IMAP/POP-Namen zurück und löscht das
neu importierte Zertifikat.

Der **Trockenlauf** meldet sich an, liest den Stand und zeigt, was passieren
würde. Er ändert nichts.

## Fehlersuche

| Meldung | Ursache und Abhilfe |
|---|---|
| Uhrzeit … weicht mehr als 5 Minuten ab | NTP auf dem Docker-Host einschalten (z. B. `timedatectl set-ntp true`). Der Container nutzt die Uhr des Hosts. |
| Kein Domänencontroller … erreichbar (Port 88) | DC im Feld „Domänencontroller“ eintragen, Firewall zwischen Docker-Host und DC prüfen. |
| Passwort falsch / Benutzer gibt es nicht | Zugangsdaten und Realm prüfen. Konto gesperrt? |
| Zum Namen … gibt es keinen Dienst (SPN HTTP/…) | Der Servername ist kein echter Computername im AD (z. B. Alias oder IP). Den FQDN des Servers eintragen; prüfen mit `setspn -L <Servername>` auf dem DC (es muss `HTTP/<FQDN>` oder `HOST/<FQDN>` geben). |
| Anmeldung angenommen, Zugriff aber verweigert | Das Konto ist nicht lokaler Administrator auf dem Exchange-Server. |
| Keine Antwort von …:5985 | WinRM-Dienst, Listener und Firewall-Regel prüfen. |
| Exchange meldet: … RBAC … / Cmdlet nicht gefunden | Konto fehlt in „Server Management“. |
| IIS nutzt noch … | Bindung der Default Web Site von Hand prüfen: IIS-Manager → Default Web Site → Bindungen → https. |
| Reverse-Proxy passt nicht zum Exchange-Server | Zuweisung am Proxy verteilen und prüfen. |

Zum Nachvollziehen auf dem Exchange-Server (Exchange-Verwaltungsshell):

```powershell
Get-ExchangeCertificate | Format-Table Thumbprint, FriendlyName, Services, NotAfter
(Get-TransportService $env:COMPUTERNAME).InternalTransportCertificateThumbprint
Get-WebBinding -Name 'Default Web Site' -Protocol https
```
