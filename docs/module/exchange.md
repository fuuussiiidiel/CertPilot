# Zielmodul: Microsoft Exchange

Spielt ein Zertifikat auf einen Exchange-Server ein und schaltet es für die
gewählten Dienste ein: IIS (Outlook im Web, ActiveSync, EWS, Autodiscover,
MAPI über HTTP), SMTP und auf Wunsch IMAP und POP. Danach prüft CertPilot per
TLS. Auf Wunsch vergleicht es auch, ob der Reverse-Proxy vor Exchange dasselbe
Zertifikat ausliefert.

Getestet mit Exchange Server SE auf Windows Server 2019 (ein Server, keine
DAG).

## Verbindung: WinRM mit Kerberos, ohne zusätzlichen Dienst

Auf dem Exchange-Server wird **nichts installiert**. CertPilot nutzt zwei
PowerShell-Endpunkte, die es dort schon gibt:

| Endpunkt | Port | Wofür |
|---|---|---|
| WinRM (`/wsman`) | 5985 | Windows-Seite: Zertifikat in den Computerspeicher importieren, IIS-Bindung lesen, IMAP/POP-Dienste neu starten |
| Exchange-PowerShell (`/PowerShell` im IIS) | 80 | Exchange-Cmdlets: `Get-`, `Enable-`, `Remove-ExchangeCertificate`, `Set-ImapSettings` usw. Derselbe Endpunkt, den die Exchange-Verwaltungsshell nutzt. |

**Warum zwei Endpunkte (Doppel-Hop):** Über WinRM angemeldet hat die Sitzung
auf dem Exchange-Server ein Kerberos-Ticket nur für diesen Server. Lädt man
dort das Exchange-Snap-in, muss es selbst das Active Directory fragen, also
mit den Zugangsdaten einen zweiten Sprung machen. Das erlaubt Windows ohne
Delegierung nicht, Exchange meldet dann „Active Directory operation failed
on . The supplied credential … is invalid“. Am Endpunkt `/PowerShell` laufen
die Cmdlets dagegen im Exchange-Dienst selbst, der das AD mit eigenem Recht
fragt und nur die Rollen des Benutzers (RBAC) prüft. Delegierung oder CredSSP
braucht CertPilot deshalb nicht.

Für beide Endpunkte gilt:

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
| Vom CertPilot-Host zum Exchange-Server: TCP 80 | Exchange-PowerShell `/PowerShell`. Direkt zum Exchange-Server, nicht über den Reverse-Proxy. |
| Vom CertPilot-Host zu einem Domänencontroller: TCP 88 | Kerberos-Ticket holen |
| Servername (FQDN) vom CertPilot-Host aus auflösbar | Kerberos braucht den Namen, keine IP-Adresse. Sonst die IP im Feld „Verbindungsadresse“ eintragen. |
| Uhrzeit auf CertPilot-Host und Domänencontroller gleich (höchstens 5 Minuten Abweichung) | Kerberos lehnt sonst ab. NTP auf dem Docker-Host einschalten. |
| Domänencontroller per DNS auffindbar oder im Feld „Domänencontroller“ eingetragen | Kerberos sucht den DC über die SRV-Einträge der Domäne. |

## Einrichtung

### 1. Dienstkonto anlegen

Im Active Directory einen eigenen Benutzer anlegen, z. B. `certpilot`, mit
langem Zufallspasswort. „Kennwort läuft nie ab“ setzen, sonst bricht die
Verteilung irgendwann mit „Passwort abgelaufen“ ab.

Das Konto braucht diese Rechte:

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

   In einer normalen PowerShell gibt es das Cmdlet nicht („Die Benennung
   Add-RoleGroupMember wurde nicht … erkannt“). Dort zuerst das Snap-in laden,
   als eine Zeile:

   ```powershell
   Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn; Add-RoleGroupMember 'Server Management' -Member 'AD\certpilot'
   ```

   Prüfen mit `Get-RoleGroupMember 'Server Management'`.

3. **Remote-PowerShell für Exchange erlaubt.** Das ist Standard. Prüfen und
   bei Bedarf einschalten (Exchange-Verwaltungsshell):

   ```powershell
   Get-User certpilot | Format-List RemotePowerShellEnabled
   Set-User certpilot -RemotePowerShellEnabled $true
   ```

`AD` steht hier für den NetBIOS-Namen der Domäne. Domänen-Admin oder
„Organization Management“ ist nicht nötig. Enger als „Server Management“
geht es mit einer eigenen Rollengruppe, siehe [Dienstkonto härten](#6-dienstkonto-härten-empfohlen).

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

Den Exchange-Endpunkt prüft man von einem Admin-Rechner in der Domäne so (mit
den Zugangsdaten des Dienstkontos):

```powershell
$s = New-PSSession -ConfigurationName Microsoft.Exchange -ConnectionUri http://exchange.ad.example.org/PowerShell/ -Authentication Kerberos -Credential (Get-Credential AD\certpilot)
Invoke-Command $s { Get-ExchangeCertificate | Select-Object Thumbprint, Services }
Remove-PSSession $s
```

Am virtuellen Verzeichnis nichts ändern: Exchange richtet `/PowerShell` bei
der Installation mit Kerberos ein (`Get-PowerShellVirtualDirectory | Format-List *Authentication*`).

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

Port 80 nutzen auch Outlook-Clients und interne Dienste (Umleitung auf HTTPS,
Autodiscover). Ihn deshalb nicht auf den CertPilot-Host beschränken. Der
Endpunkt `/PowerShell` nimmt nur Kerberos-Anmeldungen von Konten mit
Exchange-Rollen an.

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

### 6. Dienstkonto härten (empfohlen)

Das Konto ist lokaler Administrator auf dem Exchange-Server. Es soll deshalb
nur das können, was CertPilot braucht: sich per Kerberos über das Netz an
WinRM und `/PowerShell` anmelden. Alles andere sperren.

**Normale Windows-Anmeldung verhindern.** Ja, das geht, über
Benutzerrechte in einer Gruppenrichtlinie. Am einfachsten eine Gruppe
anlegen, z. B. `CertPilot-Dienstkonten`, das Konto aufnehmen und in einer
GPO für alle Computer der Domäne (Domänencontroller eingeschlossen) unter
*Computerkonfiguration → Richtlinien → Windows-Einstellungen →
Sicherheitseinstellungen → Lokale Richtlinien → Zuweisen von
Benutzerrechten* die Gruppe eintragen bei:

| Richtlinie | Verhindert |
|---|---|
| Lokal anmelden verweigern | Anmeldung an Tastatur und Bildschirm, auch an der VM-Konsole |
| Anmelden über Remotedesktopdienste verweigern | RDP |
| Anmelden als Batchauftrag verweigern | geplante Aufgaben mit diesem Konto |
| Anmelden als Dienst verweigern | Windows-Dienste mit diesem Konto |

Diese Verweigerungen gelten auch für Administratoren. **Nicht** eintragen
bei „Zugriff vom Netzwerk auf diesen Computer verweigern“: WinRM und
`/PowerShell` sind Netzwerkanmeldungen, CertPilot käme sonst nicht mehr
hinein. Danach auf dem Exchange-Server `gpupdate /force` und mit
`gpresult /h bericht.html` prüfen, ob die Richtlinie greift.

Das Feld „Anmelden an …“ (Arbeitsstationen) am AD-Benutzer **nicht**
setzen. Es lässt nur Anmeldungen von den genannten Computern zu, der
Docker-Host ist aber kein Domänencomputer. Die Verbindung von CertPilot
würde dann abgelehnt.

**Kerberos absichern.** Am AD-Benutzer:

- in die Gruppe **„Protected Users“** aufnehmen. Dann gibt es für das Konto
  kein NTLM, kein RC4 und keine Delegierung, Tickets laufen nach 4 Stunden ab,
  und Windows speichert die Anmeldedaten nirgends zwischen. CertPilot nutzt
  ohnehin nur Kerberos mit AES. Voraussetzung: Domänenfunktionsebene ab
  Windows Server 2012 R2.
- unter *Konto → Kontooptionen* „Konto ist vertraulich und kann nicht
  delegiert werden“ und „Dieses Konto unterstützt Kerberos-AES-256-Bit-
  Verschlüsselung“ einschalten.
- danach das **Passwort neu setzen** (lang und zufällig, z. B. 32 Zeichen),
  damit es AES-Schlüssel dazu gibt, und in CertPilot eintragen.
  „Kennwort läuft nie ab“ bleibt gesetzt.

**Kein Postfach.** Das Konto bekommt kein Exchange-Postfach. Ohne Postfach
gibt es keine Anmeldung an Outlook im Web oder per ActiveSync.

**Engere Exchange-Rechte statt „Server Management“.** „Server Management“
erlaubt viel mehr als Zertifikate. Eine eigene Rollengruppe mit nur den
nötigen Rollen (Exchange-Verwaltungsshell):

```powershell
New-RoleGroup 'CertPilot' -Roles 'Exchange Server Certificates', 'View-Only Configuration', 'POP3 And IMAP4 Protocols' -Members 'AD\certpilot'
Remove-RoleGroupMember 'Server Management' -Member 'AD\certpilot'
```

`POP3 And IMAP4 Protocols` ist nur nötig, wenn CertPilot IMAP oder POP
umstellen soll. Danach in CertPilot **Verbindung testen** und einen
**Trockenlauf** machen. Meldet Exchange ein fehlendes Cmdlet, fehlt dem Konto
eine Rolle.

**Netz.** Port 5985 auf dem Exchange-Server nur für den Docker-Host und eure
Admin-Rechner freigeben (siehe Schritt 3).

**Überwachen.** Im Sicherheitsprotokoll des Exchange-Servers erscheinen
Anmeldungen des Kontos als Ereignis 4624 mit Anmeldetyp 3 (Netzwerk) von
der Adresse des Docker-Hosts. Fehlgeschlagene Versuche einer lokalen oder
RDP-Anmeldung stehen als Ereignis 4625.

## Felder

### Ziel

| Feld | Bedeutung |
|---|---|
| Server (FQDN) | Vollständiger Name des Exchange-Servers im AD, z. B. `exchange.ad.example.org`. Keine IP, kein Alias wie `mail.example.org`. |
| Verbindungsadresse | Optional. IP-Adresse für die Verbindung, wenn der Name vom CertPilot-Host aus nicht auflösbar ist. Kerberos nutzt trotzdem den Namen. |
| WinRM-Port | Standard 5985. |
| Exchange-PowerShell-Port | Port des Endpunkts `/PowerShell` im IIS. Standard 80. |
| Kerberos-Realm | AD-Domäne in Großbuchstaben, z. B. `AD.EXAMPLE.ORG`. Leer: aus dem Servernamen abgeleitet. |
| Domänencontroller | Optional, kommagetrennt, z. B. `dc1.ad.example.org, dc2.ad.example.org`. Leer: Suche per DNS. |
| Benutzer | `certpilot`, `certpilot@ad.example.org` oder `AD\certpilot`. |
| Passwort | Wird verschlüsselt gespeichert. |

### Zuweisung

| Feld | Bedeutung |
|---|---|
| Dienst IIS | HTTPS-Bindung der „Default Web Site“ (Port 443). Die Site „Exchange Back End“ stellt Exchange dabei nie um, dafür gibt es den eigenen Schalter. |
| Dienst SMTP | Das Zertifikat wird Standardzertifikat für SMTP (STARTTLS). |
| Dienst IMAP / POP | Nur wenn genutzt. CertPilot setzt den Zertifikatsnamen und startet die IMAP- bzw. POP3-Dienste neu. |
| Exchange Back End (Port 444) | HTTPS-Bindung der IIS-Site „Exchange Back End“ umstellen. Standard aus. Siehe [Exchange Back End](#exchange-back-end-port-444). |
| IIS danach neu starten (iisreset) | Optional, Standard aus. Siehe [iisreset](#iisreset). |
| IMAP/POP: Zertifikatsname | Name, unter dem IMAP/POP erreichbar sind und den das Zertifikat abdeckt, z. B. `mail.example.org`. Leer: der erste Name ohne Platzhalter. |
| Alte CertPilot-Zertifikate löschen | Entfernt ältere, von CertPilot importierte Zertifikate, die weder an IIS oder Exchange Back End hängen noch SMTP-Standard sind. Das direkt vorherige Zertifikat bleibt für den Rücksprung. Fremde Zertifikate rührt CertPilot nie an. |
| Per TLS prüfen | Nach dem Verteilen HTTPS des Exchange-Servers abfragen. Adresse, Port (443) und Servername (SNI) einstellbar. |
| SMTP per STARTTLS prüfen | Zusätzlich Port 25 prüfen (siehe unten). |
| Reverse-Proxy vergleichen | Siehe nächster Abschnitt. |

## Exchange Back End (Port 444)

Exchange hat im IIS zwei Sites: „Default Web Site“ (Port 443, für die
Clients) und „Exchange Back End“ (Port 444). Der Frontend-Teil von Exchange
leitet jede Anfrage intern an Port 444 weiter. Ab Werk hängt dort das
selbstsignierte Zertifikat „Microsoft Exchange“, und so empfiehlt es
Microsoft. `Enable-ExchangeCertificate -Services IIS` ändert nur die
„Default Web Site“, die Bindung auf Port 444 fasst Exchange nie an.

Wurde auf Port 444 früher von Hand ein eigenes Zertifikat gebunden (etwa der
Wildcard), muss es dort beim Tausch ebenfalls ersetzt werden. Sonst läuft
das alte Zertifikat irgendwann ab oder wird gelöscht, und Outlook im Web,
ActiveSync und EWS fallen aus. Dafür in der Zuweisung **Exchange Back End
(Port 444)** einschalten. CertPilot dann:

- liest beim Stand die Bindung auf Port 444 mit (steht beim Verbindungstest
  als „Exchange Back End (444)“),
- bindet das neue Zertifikat über WinRM an Port 444 (`IIS:\SslBindings`,
  also direkt in http.sys; klappt das nicht, kommt das alte zurück),
- prüft danach die Bindung und schaltet beim Rücksprung auf das vorherige
  Zertifikat zurück.

Ein Zertifikat, das an Port 444 hängt, löscht CertPilot beim Aufräumen nie,
auch wenn der Schalter aus ist.

Welches Zertifikat gerade gebunden ist, zeigt **Verbindung testen** oder im
IIS-Manager: Sites → Exchange Back End → Bindungen → https (Port 444).

## iisreset

Ein `iisreset` ist nach dem Tausch normalerweise nicht nötig. Die
Zertifikate von IIS (443) und Exchange Back End (444) liegen in http.sys und
gelten sofort für jede neue Verbindung. SMTP übernimmt Exchange selbst,
IMAP/POP startet CertPilot ohnehin neu. Ob das neue Zertifikat ankommt,
zeigt die Prüfung per TLS nach dem Verteilen.

Wer trotzdem neu starten will, schaltet in der Zuweisung **IIS danach neu
starten (iisreset)** ein. CertPilot führt dann ganz am Ende des Verteilens
`iisreset /noforce` aus und wartet bis zu 90 Sekunden, bis IIS wieder
antwortet. Währenddessen sind Outlook, ActiveSync und Outlook im Web für
etwa 10 bis 30 Sekunden getrennt. Eine automatische Verteilung nach einer
Erneuerung läuft sofort, auch tagsüber. Wer das nicht will, schaltet bei der
Zuweisung „Automatisch verteilen“ aus und verteilt zu einer ruhigen Zeit von
Hand. Im Trockenlauf passiert kein Neustart.

Direkt nach dem Neustart antwortet der Exchange-Endpunkt `/PowerShell` oft
noch eine Weile mit „503 Service Unavailable“ oder „Access Denied“. Die
Prüfung nach dem Verteilen und ein etwaiger Rücksprung warten deshalb bis zu
vier Minuten und versuchen es alle zehn Sekunden erneut. Erst wenn Exchange
dann immer noch nicht antwortet oder ein anderer Fehler kommt, gilt die
Prüfung als fehlgeschlagen.

Schlägt der `iisreset` fehl, bleibt das neue Zertifikat eingestellt. Im
Ergebnis steht dann „Achtung: iisreset fehlgeschlagen …“, und IIS sollte
auf dem Server geprüft werden (`iisreset /status`).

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

1. Beide Sitzungen öffnen (WinRM und Exchange-PowerShell). Stand lesen:
   Zertifikate im Computerspeicher (über WinRM) mit den Diensten laut
   Exchange, HTTPS-Bindungen aller IIS-Sites (der Fingerabdruck jeder
   Bindung wird jedes Mal frisch aus http.sys gelesen, `netsh http show
   sslcert`), SMTP-Standardzertifikat, IMAP/POP-Namen.
2. Ist das Zertifikat noch nicht da (gleicher Thumbprint): als PFX mit
   zufälligem Einmalpasswort in den Computerspeicher importieren. Der
   Anzeigename ist „CertPilot <Name> bis <Datum>“. Die Zwischenzertifikate
   kommen nach „Zwischenzertifizierungsstellen“. Danach muss Exchange das
   Zertifikat mit `Get-ExchangeCertificate` sehen.
3. `Enable-ExchangeCertificate` für die gewählten Dienste.
4. IMAP/POP: `Set-ImapSettings`/`Set-PopSettings -X509CertificateName`,
   Dienste neu starten.
5. Auf Wunsch: Bindung von „Exchange Back End“ (Port 444) umstellen.
6. Kontrolle: Bindungen und SMTP-Standard zeigen auf das neue Zertifikat.
7. Ältere CertPilot-Zertifikate löschen. Nie gelöscht wird ein Zertifikat,
   das noch an irgendeiner HTTPS-Bindung hängt (z. B. `127.0.0.1:443`).
8. Auf Wunsch: `iisreset /noforce`, warten bis IIS wieder antwortet.
9. Prüfung per TLS, auf Wunsch per STARTTLS und am Reverse-Proxy.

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
| Active Directory operation failed on . The supplied credential … is invalid | Doppel-Hop, kam bis 0.22.0 vor. Ab 0.22.1 laufen die Exchange-Cmdlets über `/PowerShell`, CertPilot aktualisieren. |
| Exchange-Endpunkt /PowerShell (Port 80): Keine Antwort … | Port 80 vom Docker-Host zum Exchange-Server freigeben (direkt, nicht über den Reverse-Proxy). |
| Exchange-Endpunkt /PowerShell (Port 80): … Zugriff verweigert | Konto fehlt in „Server Management“ oder `RemotePowerShellEnabled` ist aus. |
| Hinweis: … Antwort(en) von Get-ExchangeCertificate nicht lesbar | Die Zertifikate stehen trotzdem in der Liste (aus dem Computerspeicher), nur die Dienste fehlen. Die Verteilung prüft IIS und SMTP selbst und funktioniert. Den Hinweis bitte als Fehler melden (ohne Servernamen). |
| Hinweis: Die Dienste je Zertifikat sind von Exchange nicht lesbar | Liste und Verteilung funktionieren, nur die Spalte der Dienste bleibt leer. Den Hinweis bitte als Fehler melden (ohne Servernamen). |
| Exchange Back End (444): keine HTTPS-Bindung gefunden | Die Site heißt anders oder hat keine Bindung auf Port 444. Im IIS-Manager prüfen. |
| Die Bindung von „Exchange Back End“ nutzt SNI | Den Haken „SNI erforderlich“ an der Bindung auf Port 444 entfernen (Exchange braucht dort kein SNI). |
| Hinweis: Get-ExchangeCertificate liefert keine Zertifikate | Dem Konto fehlt die Rolle „Exchange Server Certificates“ (in „Server Management“ enthalten). |
| Die HTTPS-Bindung der Default Web Site zeigt noch auf … | Bis 0.26.0 las CertPilot die Bindung aus einem Zwischenspeicher und hielt eine gelungene Umstellung für gescheitert. Ab 0.26.1 behoben. Tritt es danach noch auf: Bindungen und `netsh http show sslcert ipport=0.0.0.0:443` auf dem Server prüfen. |
| Verbindungstest: „Weitere HTTPS-Bindung … 127.0.0.1:443“ | Exchange legt diese Bindung für interne Zugriffe an, normalerweise mit dem selbst signierten Zertifikat „Microsoft Exchange“. Exchange und CertPilot stellen sie nicht um. Hängt dort ein gekauftes oder altes Wildcard-Zertifikat, vor dessen Ablauf im IIS-Manager wieder „Microsoft Exchange“ auswählen. |
| A command that prompts the user failed … SMTP-Standardzertifikat überschrieben werden? | Kam bis 0.26.2 vor (Schalter `-Force` kam nicht an). Ab 0.26.3 behoben, CertPilot aktualisieren. |
| IIS nutzt noch … | Bindung der Default Web Site von Hand prüfen: IIS-Manager → Default Web Site → Bindungen → https. |
| Reverse-Proxy passt nicht zum Exchange-Server | Zuweisung am Proxy verteilen und prüfen. |

Zum Nachvollziehen auf dem Exchange-Server (Exchange-Verwaltungsshell):

```powershell
Get-ExchangeCertificate | Format-Table Thumbprint, FriendlyName, Services, NotAfter
(Get-TransportService $env:COMPUTERNAME).InternalTransportCertificateThumbprint
Get-WebBinding -Name 'Default Web Site' -Protocol https
netsh http show sslcert ipport=0.0.0.0:443
```
