# Zielmodul: nginx (SSH)

Modul: `nginx`

Bringt ein Zertifikat per SSH auf einen nginx-Server, testet die
Konfiguration (`nginx -t`) und lädt nginx neu. Danach prüft CertPilot per
TLS. Schlägt der Konfigurationstest fehl, wird nginx nicht neu geladen und
die alten Dateien werden wiederhergestellt.

Ablauf, Felder einer Zuweisung und Fehlerbehebung: [Linux-Server (SSH)](linux-ssh.md).
Die Einrichtung entspricht [Apache](apache.md), mit diesen Unterschieden:

Das Einrichtungsskript auf der Seite des Ziels erzeugt mit sudo die Regel für
genau `nginx -t` und `systemctl reload nginx`. Ohne sudo (Haken aus)
springt der Benutzer auf `root`, und das Skript trägt nur den Schlüssel für root ein.

**nginx-Konfiguration** (im passenden `server`-Block):

```nginx
ssl_certificate     /etc/ssl/certpilot/example.org/fullchain.pem;
ssl_certificate_key /etc/ssl/certpilot/example.org/privkey.pem;
```

## Konfigurationsfelder (Ziel)

| Feld | Bedeutung |
|---|---|
| Server, SSH-Port, Benutzer | wie beim [Linux-Server](linux-ssh.md#konfigurationsfelder) |
| Befehle mit sudo ausführen | Stellt `sudo -n` vor die beiden Befehle. Aus, wenn es auf dem Server kein sudo gibt (dann als root anmelden). |
| Befehl: Konfiguration testen | Standard `nginx -t` |
| Befehl: nginx neu laden | Standard `systemctl reload nginx` |

Die beiden Befehle setzt und ändert nur ein Administrator. Bediener können das Ziel sonst bearbeiten, die Befehle bleiben dabei, wie sie sind.
