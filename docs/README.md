# CertPilot – Dokumentation

## Inhalt

| Dokument | Inhalt |
|---|---|
| [Installation und Update](installation.md) | Einrichtung auf dem Docker-Host, Update, Fehlerbehebung |
| [Sicherung und Wiederherstellung](sicherung.md) | Was gesichert wird, Sicherung anlegen, einspielen, Umzug auf einen neuen Host |
| [Bedienung](bedienung.md) | Die Weboberfläche |
| [Zertifikate](zertifikate.md) | Zertifikate anlegen, ausstellen, importieren, erneuern, herunterladen; Fehlerbehebung |
| [Architektur](architektur.md) | Aufbau, Begriffe, Datenfluss, Projektstruktur |
| [Neues Modul schreiben](neues-modul.md) | Anleitung für eigene DNS- und Zielmodule, Formate |
| [Changelog](changelog.md) | Änderungen je Version |

**DNS-Anbieter**

| Seite | Inhalt |
|---|---|
| [IONOS](dns/ionos.md) | API-Schlüssel erzeugen, Rechte, Fehlerbehebung |
| [OVHcloud](dns/ovh.md) | Zugangsdaten mit minimalen Rechten erzeugen, Fehlerbehebung |
| [AutoDNS (InterNetX)](dns/autodns.md) | API-Benutzer mit minimalen Rechten anlegen, Kontext, Fehlerbehebung |

**Zielmodule**

| Seite | Inhalt |
|---|---|
| [Lokaler Export](module/lokaler-export.md) | Dateien in einen Ordner auf dem Docker-Host schreiben |
| [Linux-Server (SSH)](module/linux-ssh.md) | Dateien per SSH auf beliebige Linux-Server, eigene Befehle; Einrichtung des Zielservers |
| [Apache (SSH)](module/apache.md) | Apache-Server mit Konfigurationstest und Neuladen |
| [nginx (SSH)](module/nginx.md) | nginx-Server mit Konfigurationstest und Neuladen |
| [Securepoint UTM](module/securepoint.md) | Import per SSH, Zuweisung an Weboberfläche, Mailrelay, Reverse-Proxy …; Einrichtung des Admin-Benutzers |
| [Synology DSM](module/synology.md) | Import über die DSM-API, Dienste umhängen (DSM-Oberfläche, FTPS …), Standardzertifikat; Einrichtung des Benutzers |
| [Microsoft Exchange](module/exchange.md) | Import per PowerShell-Remoting (WinRM, nur Kerberos), IIS/SMTP/IMAP/POP, Vergleich mit dem Reverse-Proxy; Einrichtung des Dienstkontos |
| [Windows-Server (Dateien)](module/windows-dateien.md) | Datei (PFX, PEM, DER/CER) per PowerShell-Remoting (WinRM, nur Kerberos) in einen beliebigen Ordner, frei wählbarer Dateiname, danach Windows-Dienst neu starten (z. B. Tomcat) |

## Funktionsweise im Überblick

```
 QUELLEN             ZERTIFIKATE           ZUWEISUNGEN                    ZIELE
 ACME (DNS-01) ──┐                                                     ┌─ Apache
   über DNS-     │   ┌─────────────┐   Zertifikat A → Apache (PEM)     ├─ Securepoint UTM
   Modul         ├─► │  Bestand    │─► Zertifikat A → UTM (Mail-Relay) ├─ nginx
 Import ─────────┘   └─────────────┘   Zertifikat B → …                └─ …
```

1. Ein **Zertifikat** wird angelegt: Namen (z. B. eine Wildcard und die Hauptdomain) und **Quelle** (ACME mit einem DNS-Modul oder Import).
2. CertPilot holt das Zertifikat und erneuert es automatisch, bevor es abläuft.
3. **Zuweisungen** legen fest, welches Zertifikat an welches **Ziel** geht und wie (Format, Pfade, Dienste auf dem Zielsystem).
4. Nach jeder Erneuerung wird an alle zugewiesenen Ziele verteilt, danach per TLS-Abfrage geprüft und bei Fehlern, wo möglich, auf das alte Zertifikat zurückgerollt.
5. Alles wird protokolliert. Bei Fehlern und kurz vor Ablauf gibt es eine E-Mail.

Details: [Architektur](architektur.md).
