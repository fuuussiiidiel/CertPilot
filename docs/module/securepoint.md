# Zielmodul: Securepoint UTM

Importiert ein Zertifikat per SSH auf eine Securepoint UTM und weist es dort
Diensten zu: Weboberfläche, Mailrelay, Reverse-Proxy, Clientless VPN und
Captive Portal. Danach prüft CertPilot, ob die Dienste das neue Zertifikat
benutzen, und auf Wunsch per TLS, ob es auch ausgeliefert wird.

Getestet mit Firmware **14.2**. Die UTM bietet keine offizielle Schnittstelle
für den Import. CertPilot benutzt deshalb den JSON-Modus der Kommandozeile
(CLI), den auch die Weboberfläche verwendet. Nach größeren Firmware-Updates
lohnt ein Trockenlauf.

## Einrichtung auf der UTM

### 1. Eigenen Admin-Benutzer anlegen

CertPilot sollte nicht als `admin` arbeiten, sondern mit einem eigenen
Benutzer:

1. **Authentifizierung → Benutzer**: Benutzer `certpilot` anlegen, mit einem
   langen Zufallspasswort (30 Zeichen oder mehr).
2. Den Benutzer in eine Gruppe mit der Berechtigung **Firewall Administrator**
   aufnehmen. Ohne diese Berechtigung gibt es keinen Zugang zur CLI.

Ein Admin-Benutzer landet per SSH direkt in der CLI. Eine Berechtigung „nur
Zertifikate“ oder „nur SSH“ bietet die UTM nicht. Deshalb ist der nächste
Schritt wichtig.

### 2. SSH nur vom CertPilot-Host erlauben

Unter **Netzwerk → Servereinstellungen → Administration** SSH nur für die
IP-Adresse des Docker-Hosts freigeben, auf dem CertPilot läuft. Die
Admin-Oberfläche (Port 11115) braucht CertPilot nicht.

**SSH-Sicherheitsmodus** (Authentifizierung → SSH-Einstellungen): „Mittel“
oder „Hoch“ funktionieren. Mit **„Sehr hoch“ kann sich CertPilot nicht
verbinden**: Dort ist nur das Verfahren `chacha20-poly1305` erlaubt, das die
SSH-Bibliothek von CertPilot nicht beherrscht.

### 3. Ziel in CertPilot anlegen

**Ziele → Ziel hinzufügen → Securepoint UTM**, Adresse, Benutzer und Passwort
eintragen, dann **Verbindung testen**. Beim ersten Test merkt sich CertPilot
den Server-Schlüssel der UTM. Den Fingerabdruck vorher vergleichen, z. B. auf
der UTM-Konsole oder mit `ssh-keyscan` vom Docker-Host aus.

Der Verbindungstest zeigt die Firmware und für jeden Dienst das Zertifikat,
das er gerade benutzt.

### Alternative: root mit SSH-Schlüssel

Eine Anmeldung mit Schlüssel bietet die UTM nur für root an. root hat volle
Linux-Rechte auf der Firewall, und der SSH-Sicherheitsmodus muss dafür auf
„Mittel“ oder „Benutzerdefiniert“ mit Root-Zugriff stehen. Deshalb ist der
Admin-Benutzer mit Passwort die bessere Wahl. Wer trotzdem root nimmt:

1. Den öffentlichen Schlüssel von CertPilot (**Einstellungen → SSH-Schlüssel**)
   auf der UTM eintragen:
   `system ssh pubkey new key "ssh-ed25519 AAAA… certpilot"`
2. Die ID mit `system ssh pubkey get` nachsehen und den Schlüssel aktivieren:
   `system ssh pubkey enable id 1`
3. Anmeldung per Schlüssel einschalten:
   `extc global set variable "GLOB_SSH_PUBKEY_AUTH" value 1`, dann
   `system update system`
4. In CertPilot als Benutzer `root` eintragen, das Passwort leer lassen.
   CertPilot startet die CLI dann selbst mit `spcli`.

## Konfigurationsfelder (Ziel)

| Feld | Bedeutung |
|---|---|
| UTM | DNS-Name oder IP-Adresse der UTM |
| SSH-Port | Standard 22 |
| Benutzer | Empfohlen `certpilot` (Admin-Benutzer). `root` meldet sich mit dem SSH-Schlüssel an. |
| Passwort | Passwort des Benutzers, verschlüsselt gespeichert. Bei root leer. |

## Zuweisung: welche Dienste?

Pro Zuweisung wird angehakt, welche Dienste das Zertifikat bekommen. Ein
Zertifikat kann mehrere Dienste bedienen, verschiedene Zertifikate können
verschiedene Dienste bedienen (z. B. Wildcard für Weboberfläche und
Mailrelay, ein anderes für den Reverse-Proxy).

| Haken | Auf der UTM | Variable |
|---|---|---|
| Weboberfläche (Admin- und User-Interface) | Netzwerk → Servereinstellungen → Webserver → Zertifikat | `webserver` / `WEBUI_CERT_ID` |
| Mailrelay (TLS als Server) | Anwendungen → Mailrelay → Relaying → TLS-Einstellungen → Zertifikat | `smtpd` / `TLS_CERT_CN` |
| Reverse-Proxy (globales Zertifikat) | Anwendungen → Reverse-Proxy → Einstellungen → SSL-Zertifikat | `squid-reverse` / `SSLPROXY_CERT_ID` |
| Clientless VPN | VPN → Clientless VPN | `cvpn` / `CVPN_CERT_ID` |
| Captive Portal | Anwendungen → Captive Portal | `http_proxy` / `CAPTIVEPORTAL_CERT_ID` |

Nicht dabei: die **SSL-Interception** des HTTP-Proxys (braucht eine eigene CA,
kein Let's-Encrypt-Zertifikat), **SSL-VPN** und **IPSec** (dort hängen die
Zertifikate an der CA der UTM selbst). Zertifikate für einzelne Seiten des
Reverse-Proxys folgen in einem späteren Paket.

**Zertifikat für später hinterlegen:** Ein Haken bei einem Dienst, der auf der
UTM (noch) nicht läuft, ist erlaubt. CertPilot trägt das Zertifikat ein und
meldet nur „Nicht gestartet (Zertifikat ist eingetragen)“. Wird der Dienst
später gestartet, benutzt er gleich das richtige Zertifikat.

**Prüfen per TLS:** Ist die Weboberfläche gewählt, prüft CertPilot ohne
weitere Angaben die Adresse der UTM auf Port 443 (User-Interface). Andere
Adresse oder Port 11115 (Admin-Oberfläche) lassen sich in der Zuweisung
eintragen. Das **Mailrelay** lässt sich per STARTTLS prüfen: Adresse der UTM
und Port 25 eintragen, das Protokoll erkennt CertPilot am Port (Feld „Prüfen:
Protokoll“, sonst fest auf *SMTP mit STARTTLS* stellen). Ohne Weboberfläche und
ohne Adresse wird nur geprüft, ob die Dienste auf der UTM auf das neue
Zertifikat zeigen.

## Was beim Verteilen passiert

1. CertPilot liest die Zertifikatsliste der UTM.
2. Fehlende **Zwischenzertifikate** (z. B. Let's Encrypt E5, R11) werden
   einzeln importiert, ohne Schlüssel. Die UTM übernimmt die Kette nicht
   zusammen mit dem Zertifikat.
3. Das **Zertifikat mit privatem Schlüssel** wird importiert, Name z. B.
   `CertPilot: *.example.com bis 2027-03-01`. Ist es schon auf der UTM,
   benutzt CertPilot das vorhandene.
4. Die gewählten **Dienste werden umgestellt.** Die bisherigen Werte merkt sich
   CertPilot für den Rücksprung.
5. Die betroffenen **Dienste werden neu gestartet**, die Weboberfläche zuletzt
   (sie ist dabei einige Sekunden nicht erreichbar). Danach wird die
   **Konfiguration gespeichert** (`system config save`), damit die Änderung
   einen Neustart der UTM übersteht. Ein Dienst, der auf der UTM nicht läuft,
   lässt sich nicht neu starten. Das ist kein Abbruchgrund: CertPilot meldet
   ihn als Hinweis, das Zertifikat ist trotzdem eingetragen und gilt, sobald
   der Dienst läuft.
6. Ältere von CertPilot importierte Zertifikate, die kein Dienst mehr nutzt,
   werden gelöscht. Das direkt vorherige bleibt, damit ein Rücksprung möglich
   ist. Zertifikate, die nicht von CertPilot stammen (Name beginnt nicht mit
   „CertPilot:“), rührt CertPilot nie an.

**Trockenlauf:** liest Zertifikate und Dienste und zeigt, was importiert und
umgestellt würde. Auf der UTM ändert sich nichts.

**Rücksprung:** Schlägt die Prüfung fehl, stellt CertPilot die alten Werte
wieder ein, startet die Dienste neu und löscht das gerade importierte
Zertifikat.

## Zuweisung oder Ziel löschen

„Auch Dateien löschen“ entfernt auf der UTM die von CertPilot importierten
Zertifikate, die kein Dienst mehr benutzt. Ein Zertifikat, das noch einem
Dienst zugewiesen ist, bleibt: Die UTM braucht für jeden Dienst ein
Zertifikat. Erst auf der UTM ein anderes Zertifikat wählen, dann wird es beim
nächsten Aufräumen entfernt.

## Fehlerbehebung

| Meldung | Ursache und Lösung |
|---|---|
| Anmeldung als certpilot abgelehnt | Passwort prüfen; der Benutzer braucht eine Gruppe mit „Firewall Administrator“. |
| antwortet nicht (Zeitüberschreitung) | SSH ist für den Docker-Host nicht freigegeben (Servereinstellungen → Administration) oder die UTM ist nicht erreichbar. |
| keine gemeinsamen Verschlüsselungsverfahren | SSH-Sicherheitsmodus „Sehr hoch“; auf „Hoch“ stellen. |
| Der Server-Schlüssel hat sich geändert | UTM neu installiert oder ein anderes Gerät unter der Adresse. Erst prüfen, dann die genannte known_hosts-Datei auf dem Docker-Host löschen und neu testen. |
| Zertifikat mit demselben Schlüssel, aber anderer Laufzeit | Die UTM erlaubt jeden Schlüssel nur einmal. Das alte Zertifikat auf der UTM löschen oder ein neues mit neuem Schlüssel ausstellen (CertPilot erzeugt bei jeder Erneuerung einen neuen Schlüssel). |
| Die UTM kennt die Variable … nicht | Den Dienst gibt es auf dieser Firmware nicht oder anders. Haken entfernen und melden, welche Firmware läuft. |
| keine TLS-Verbindung: Name or service not known | Der Name unter „Prüfen: Adresse“ lässt sich im CertPilot-Container nicht auflösen. Die IP-Adresse der UTM eintragen (oder das Feld leer lassen) und den Namen, falls nötig, unter „Servername (SNI)“. |
| Prüfung fehlgeschlagen: liefert ein anderes Zertifikat aus | Prüfadresse und Port in der Zuweisung kontrollieren; ist Port 443 für den Docker-Host gesperrt, eine andere Adresse eintragen. |

## Befehle auf der UTM (zum Nachvollziehen)

Was CertPilot schickt, lässt sich als Admin-Benutzer per SSH nachstellen:

```
cert get                                                      # Zertifikate, Spalte used_by_app: wer sie nutzt
extc value get application "webserver"                        # WEBUI_CERT_ID
extc value set application "webserver" variable "WEBUI_CERT_ID" value "123"
appmgmt restart application "webserver"
system config save
```

Der Import läuft über den JSON-Modus: zuerst die Zeile `cli json`, dann eine
Zeile `{"module":"cert","command":["import"],"arguments":{"name":"…","certificate":"…"}}`.
Im Feld `certificate` stehen Zertifikat und privater Schlüssel als ein PEM-Text,
Zeilenumbrüche als `\n`.
