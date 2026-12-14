# DNS-Anbieter: OVHcloud

Modul: `ovh` · lego-Anbieter: `ovh` · API: <https://eu.api.ovh.com/>

CertPilot legt über die OVH-API kurzzeitig einen TXT-Eintrag
`_acme-challenge.<domain>` an und löscht ihn danach wieder. Verwendet wird
die Anmeldung mit **Application Key, Application Secret und Consumer Key**.

## Zugangsdaten mit minimalen Rechten erzeugen

Am einfachsten über die Token-Seite von OVH. Für Kunden in Europa:
<https://eu.api.ovh.com/createToken/> (Kanada: `https://ca.api.ovh.com/createToken/`,
USA: `https://api.us.ovhcloud.com/createToken/`). Die Seite erzeugt alle drei
Werte in einem Schritt.

1. Mit dem OVH-Konto anmelden.
2. Anwendungsname und Beschreibung, z. B. „CertPilot“.
3. **Gültigkeit:** „Unlimited“, sonst bricht die automatische Erneuerung später ab.
4. **Rechte (Rights)**, genau diese zwei Zeilen und nichts sonst:

   | Methode | Pfad |
   |---|---|
   | `POST` | `/domain/zone/*` |
   | `DELETE` | `/domain/zone/*` |

   Das sind die Rechte, die lego für OVH empfiehlt (TXT-Eintrag anlegen, Zone aktualisieren, Eintrag löschen). Wer noch enger eingrenzen will, ersetzt `*` durch die Zone, z. B. `/domain/zone/example.org/*`.

5. Erstellen. OVH zeigt **Application Key**, **Application Secret** und **Consumer Key** an. Alle drei notieren.

## In CertPilot eintragen

**DNS-Zugänge → DNS-Zugang hinzufügen → OVHcloud**

| Feld | Inhalt |
|---|---|
| Name | frei wählbar, z. B. „OVH“ |
| API-Endpunkt | OVH Europa (`ovh-eu`), Kanada (`ovh-ca`) oder USA (`ovh-us`) |
| Application Key | aus Schritt 5 |
| Application Secret | aus Schritt 5 (verschlüsselt gespeichert) |
| Consumer Key | aus Schritt 5 (verschlüsselt gespeichert) |

Danach **Verbindung testen**. CertPilot fragt die eigenen Zugangsdaten ab
(`GET /auth/currentCredential`) und verändert nichts. Im Erfolgsfall erscheinen
die erteilten Rechte. Mit minimalen Rechten kann OVH diese Abfrage auch
verweigern. CertPilot meldet dann trotzdem „Zugangsdaten gültig“, weil die
Anmeldung selbst funktioniert hat.

## Fehlerbehebung

| Meldung | Ursache und Lösung |
|---|---|
| „OVH lehnt die Zugangsdaten ab … Invalid credential“ | Consumer Key falsch, abgelaufen oder gelöscht. Neue Zugangsdaten erzeugen. |
| „… Invalid application key“ / „Invalid signature“ | Application Key oder Secret falsch, oder falscher API-Endpunkt (z. B. ovh-ca statt ovh-eu). |
| „Consumer Key ist nicht freigeschaltet“ | Die Freigabe auf der OVH-Seite wurde nicht abgeschlossen. Zugangsdaten neu erzeugen. |
| „Keine Verbindung zu eu.api.ovh.com“ | Der Docker-Host erreicht die OVH-API nicht. Test auf dem Host: `curl -s https://eu.api.ovh.com/1.0/auth/time` |
