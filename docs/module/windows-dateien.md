# Zielmodul: Windows-Server (Dateien)

Schreibt das Zertifikat als Datei in einen beliebigen Ordner auf einem
Windows-Server und startet danach auf Wunsch einen Windows-Dienst neu. Gedacht
für Dienste, die ihr Zertifikat aus einer Datei lesen: Apache Tomcat (Keystore
als PFX), andere Java-Anwendungen, eigene Software.

Format, Ordner und **Dateiname** legt jede Zuweisung selbst fest, z. B.
`C:\Program Files\Apache Software Foundation\Tomcat 9.0\conf\wildcard_example-org.pfx`
mit einem festen PFX-Passwort.

Für Exchange gibt es ein [eigenes Modul](exchange.md), das das Zertifikat in
den Zertifikatsspeicher importiert und den Diensten zuweist.

## Verbindung: WinRM mit Kerberos, ohne zusätzlichen Dienst

Auf dem Windows-Server wird **nichts installiert**. CertPilot nutzt den
vorhandenen WinRM-Dienst (Port 5985), genau wie beim
[Exchange-Modul](exchange.md#verbindung-winrm-mit-kerberos-ohne-zusätzlichen-dienst):

- **Nur Kerberos**, kein NTLM, auch nicht als Rückfall.
- **Jede Nachricht ist verschlüsselt** (Kerberos-Sitzungsschlüssel, AES),
  auch die Zertifikatsdatei mit dem privaten Schlüssel.
- **Der Server wird geprüft** (Ticket für `HTTP/<FQDN>`).
- Der CertPilot-Host muss **nicht** Mitglied der Domäne sein.

Voraussetzungen im Netz:

| Was | Warum |
|---|---|
| Vom CertPilot-Host zum Windows-Server: TCP 5985 | WinRM |
| Vom CertPilot-Host zu einem Domänencontroller: TCP 88 | Kerberos-Ticket holen |
| Servername (FQDN) vom CertPilot-Host aus auflösbar | Kerberos braucht den Namen, keine IP-Adresse. Sonst die IP im Feld „Verbindungsadresse“ eintragen. |
| Uhrzeit auf CertPilot-Host und Domänencontroller gleich (höchstens 5 Minuten Abweichung) | Kerberos lehnt sonst ab. |

## Einrichtung

### 1. Dienstkonto

Ein Domänenbenutzer, z. B. `certpilot`, mit langem Zufallspasswort und
„Kennwort läuft nie ab“. Gibt es schon einen für das Exchange-Modul, kann
derselbe benutzt werden.

Das Konto muss auf dem Windows-Server **lokaler Administrator** sein. Nur dann
darf es in Ordner wie `C:\Program Files\…` schreiben und Dienste neu starten.
Auf dem Server in einer PowerShell als Administrator:

```powershell
Add-LocalGroupMember -Group Administratoren -Member 'AD\certpilot'
```

(Auf englischen Systemen heißt die Gruppe `Administrators`. `AD` steht für
den NetBIOS-Namen der Domäne.) Der Verbindungstest zeigt, ob das Konto
Administrator ist.

### 2. WinRM prüfen

Auf dem Server (PowerShell als Administrator):

```powershell
Get-Service WinRM
winrm enumerate winrm/config/listener
winrm get winrm/config/service/auth
```

Erwartet: Dienst „Running“, ein Listener mit `Transport = HTTP`,
`Port = 5985` und `Kerberos = true`. Fehlt der Listener, richtet
`winrm quickconfig` ihn ein. `AllowUnencrypted` bleibt auf `false`.

### 3. Ziel anlegen

**Ziele → Ziel anlegen → Windows-Server (Dateien)**:

| Feld | Beispiel |
|---|---|
| Server (FQDN) | `app.ad.example.org` |
| Kerberos-Realm | leer (wird aus dem Namen abgeleitet) oder `AD.EXAMPLE.ORG` |
| Benutzer | `certpilot` |
| Passwort | das Passwort des Dienstkontos (wird verschlüsselt gespeichert) |

Danach **Verbindung testen**. Erwartet: „Verbindung erfolgreich“, angemeldet
als `AD\certpilot`, kein Hinweis „kein Administrator“.

### 4. Zuweisung anlegen

Beim Zertifikat **Zuweisung hinzufügen** und das Ziel wählen:

| Feld | Bedeutung |
|---|---|
| Format | PKCS#12/PFX, PEM in mehreren Varianten oder DER |
| Zielordner | absoluter Windows-Pfad. Fehlt der Ordner, legt CertPilot ihn an. |
| Dateiname | Bei Formaten mit einer Datei (PFX, DER, „PEM: alles in einer Datei“) der genaue Name, z. B. `wildcard_example-org.pfx` oder `zertifikat.cer`. Bei Formaten mit mehreren Dateien wird er vorangestellt: `tomcat_` ergibt `tomcat_fullchain.pem` und `tomcat_privkey.pem`. Leer: der Name des Formats, z. B. `certificate.pfx`. |
| PFX-Passwort | nur für PFX. Wird verschlüsselt gespeichert. |
| Dienst danach neu starten | Dienstname wie in `services.msc` unter „Dienstname“, z. B. `Tomcat9`, oder der Anzeigename. Leer: kein Neustart. |
| Prüfen: Adresse/Port | wo nach dem Verteilen per TLS geprüft wird, z. B. `app.example.org` und `8443` |

Eine `.cer`-Datei ist meist das Zertifikat ohne Schlüssel. Dafür das Format
**DER** (binär) wählen und als Dateinamen `….cer` eintragen. Wird das
Zertifikat als Text (Base64) gebraucht, das Format **PEM** mit einer Datei
nehmen.

Zuerst einen **Trockenlauf** machen. Er zeigt, ob der Ordner beschreibbar ist
(dafür legt CertPilot kurz eine Testdatei an und löscht sie sofort wieder),
welche Dateien ersetzt oder neu geschrieben würden und ob es den Dienst gibt.
Er verändert nichts und startet nichts neu.

## Beispiel: Apache Tomcat

Ausgangslage: Tomcat liest den Keystore
`conf\wildcard_example-org.pfx` mit dem Passwort aus der `server.xml`:

```xml
<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol"
           maxThreads="150" SSLEnabled="true">
  <SSLHostConfig>
    <Certificate certificateKeystoreFile="conf/wildcard_example-org.pfx"
                 certificateKeystorePassword="…"
                 certificateKeystoreType="PKCS12" type="RSA" />
  </SSLHostConfig>
</Connector>
```

Zuweisung:

| Feld | Wert |
|---|---|
| Format | PKCS#12 / PFX |
| Zielordner | `C:\Program Files\Apache Software Foundation\Tomcat 9.0\conf` |
| Dateiname | `wildcard_example-org.pfx` |
| PFX-Passwort | dasselbe wie `certificateKeystorePassword` |
| Dienst danach neu starten | `Tomcat9` |
| Prüfen: Adresse / Port | `app.example.org` / `8443` |

Die `server.xml` bleibt unverändert, CertPilot ersetzt nur die Datei. Den
Dienstnamen zeigt `Get-Service *tomcat*` auf dem Server.

Läuft Tomcat mit einem älteren Java (Java 8 vor Update 301), kann es die
moderne PFX-Verschlüsselung nicht lesen. Dann „PFX: alte Verschlüsselung
(3DES)“ einschalten.

## Ablauf beim Verteilen

1. Datei(en) im gewählten Format erzeugen.
2. **Sicherung:** vorhandene Dateien gleichen Namens vom Server lesen und im
   Arbeitsordner der Instanz in CertPilot ablegen (nur für root lesbar).
3. Fehlenden Zielordner anlegen.
4. Jede Datei erst als `<Name>.certpilot-neu` daneben schreiben und dann die
   alte damit ersetzen. Die Berechtigungen (ACL) einer vorhandenen Datei
   bleiben dabei erhalten. Eine neue Datei erbt die Rechte des Ordners.
5. Dienst neu starten und bis zu 90 Sekunden warten, bis er wieder „Running“
   meldet.
6. **Prüfung:** Dateien zurücklesen und mit dem verteilten Stand vergleichen.
   Ist eine TLS-Prüfung eingerichtet, fragt CertPilot den Dienst ab. Nach
   einem Neustart versucht es das bis zu 2 Minuten lang, weil z. B. Tomcat
   eine Weile zum Starten braucht.

Schlägt ein Schritt oder die Prüfung fehl, springt CertPilot zurück: alte
Dateien wieder einspielen, neu angelegte Dateien und leere neue Ordner
entfernen und den Dienst erneut starten, falls er schon neu gestartet wurde.

Beim Löschen einer Zuweisung fragt CertPilot, ob die Dateien bleiben sollen.
Mit „Auch Dateien löschen“ entfernt es die eigenen Dateien, aber keine Ordner,
und startet den Dienst nicht neu. Danach findet der Dienst die Datei beim
nächsten Start nicht mehr. Wird die Datei noch gebraucht, „Dateien behalten“
wählen.

## Sicherheit

- Die Zertifikatsdatei mit dem privaten Schlüssel geht nur verschlüsselt über
  die Leitung (Kerberos, siehe oben).
- Pfade, Dateinamen, Dienstnamen und Dateiinhalte gehen Base64-kodiert in die
  PowerShell-Skripte. Was im Formular steht, kann die Skripte nicht verändern.
- Dienstnamen mit Platzhaltern (`*`, `?`) lehnt CertPilot ab, damit nie
  mehrere Dienste neu gestartet werden.
- Der private Schlüssel liegt auf dem Server so geschützt wie der Ordner.
  `conf` von Tomcat unter `C:\Program Files` dürfen normale Benutzer nur
  lesen. Wer auch das Lesen beschränken will, setzt die Rechte des Ordners
  entsprechend. CertPilot ändert keine Berechtigungen.

## Fehlersuche

| Meldung | Ursache und Lösung |
|---|---|
| „Kerberos: …“ | wie beim [Exchange-Modul](exchange.md#fehlersuche) |
| „WinRM: Anmeldung angenommen, Zugriff aber verweigert“ | Das Konto ist auf dem Server kein Administrator (siehe Einrichtung, Schritt 1). |
| „Trockenlauf: In … darf certpilot nicht schreiben“ | Keine Schreibrechte im Ordner. Konto zum lokalen Administrator machen oder dem Konto Schreibrechte auf den Ordner geben. |
| „Dienst nicht gefunden: …“ | Dienstname falsch. `Get-Service` auf dem Server zeigt Namen und Anzeigenamen. |
| „Dienst … konnte nicht gestartet werden“ oder Zeitüberschreitung | Der Dienst startet mit der neuen Datei nicht, z. B. falsches PFX-Passwort oder altes Java (dann „alte Verschlüsselung (3DES)“). CertPilot hat die alte Datei zurückgespielt und den Dienst erneut gestartet. Ereignisanzeige bzw. Tomcat-Logs (`logs\catalina.*.log`) prüfen. |
| „Prüfung fehlgeschlagen: … liefert ein anderes Zertifikat aus“ | Der Dienst liest eine andere Datei. Pfad in der Konfiguration des Dienstes (z. B. `server.xml`) mit Zielordner und Dateiname vergleichen. |
