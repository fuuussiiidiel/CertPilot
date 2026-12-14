# DNS-Anbieter: IONOS

Modul: `ionos` · lego-Anbieter: `ionos` · API: <https://developer.hosting.ionos.com/docs/dns>

CertPilot legt über die DNS-API von IONOS kurzzeitig einen TXT-Eintrag
`_acme-challenge.<domain>` an. Damit weist es Let's Encrypt nach, dass die
Domain dir gehört. Danach wird der Eintrag wieder gelöscht.

## API-Schlüssel erzeugen

1. Im IONOS-Developer-Portal anmelden: <https://developer.hosting.ionos.com/> (mit den normalen IONOS-Zugangsdaten).
2. Unter **API-Schlüssel / API Keys** einen neuen Schlüssel erzeugen.
3. Angezeigt werden **Präfix** (öffentlich) und **geheimer Schlüssel**. Den geheimen Teil sofort notieren: IONOS zeigt ihn nur einmal an.

**Rechte:** IONOS kennt für API-Schlüssel keine feineren Rechte. Ein Schlüssel
darf alle DNS-Zonen des Vertrags lesen und ändern. Deshalb:

- einen eigenen Schlüssel nur für CertPilot verwenden (nicht mit anderen Werkzeugen teilen),
- ihn in IONOS löschen, wenn CertPilot nicht mehr genutzt wird.

## In CertPilot eintragen

**DNS-Zugänge → DNS-Zugang hinzufügen → IONOS**

| Feld | Inhalt |
|---|---|
| Name | frei wählbar, z. B. „IONOS“ |
| API-Schlüssel: Präfix | der öffentliche Teil |
| API-Schlüssel: Geheimer Teil | der geheime Teil (wird verschlüsselt gespeichert) |

Danach **Verbindung testen**. CertPilot fragt dabei nur die Liste der
DNS-Zonen ab und verändert nichts. Im Erfolgsfall erscheinen alle Zonen. Die
Domain, für die du Zertifikate willst, muss dabei sein.

## Fehlerbehebung

| Meldung | Ursache und Lösung |
|---|---|
| „IONOS lehnt den API-Schlüssel ab“ | Präfix oder geheimer Teil falsch oder der Schlüssel wurde gelöscht. Neuen Schlüssel erzeugen und beide Teile neu eintragen. |
| „Keine Verbindung zu api.hosting.ionos.com“ | Der Docker-Host erreicht die IONOS-API nicht (Firewall, DNS, Proxy). Test auf dem Host: `curl -sI https://api.hosting.ionos.com` |
| Domain fehlt in der Zonenliste | Die Domain liegt in einem anderen IONOS-Vertrag oder ihr DNS wird nicht bei IONOS verwaltet (Nameserver prüfen). |
| Ausstellung läuft 15 Minuten und endet mit `propagation: time limit exceeded` | lego wartet bei IONOS bis zu 15 Minuten, bis der TXT-Eintrag auf den Nameservern von IONOS zu sehen ist. Führt das interne DNS dieselbe Domain (Split-DNS, z. B. Active Directory), unter **Einstellungen → DNS-Server für die Prüfung** öffentliche DNS-Server eintragen, z. B. `1.1.1.1, 8.8.8.8`. Siehe [Ausstellung dauert lange](../zertifikate.md#ausstellung-dauert-lange-oder-bricht-mit-zeitlimit-ab). |
| Zwei TXT-Einträge `_acme-challenge` | Richtig bei Wildcard-Zertifikaten (`example.org` und `*.example.org`): je Name ein Nachweis. Sie werden nach der Prüfung gelöscht. |
