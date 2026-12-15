# DNS-Anbieter: AutoDNS (InterNetX)

Modul: `autodns` · lego-Anbieter: `autodns` · API: <https://help.internetx.com/display/APIJSONEN>

Für Domains, deren DNS bei AutoDNS von InterNetX liegt (Verwaltung unter
<https://login.autodns.com/>). CertPilot legt über die JSON-API von AutoDNS
kurzzeitig einen TXT-Eintrag `_acme-challenge.<domain>` an. Damit weist es
Let's Encrypt nach, dass die Domain dir gehört. Danach wird der Eintrag
wieder gelöscht.

## API-Benutzer anlegen

Nicht den eigenen Hauptzugang eintragen, sondern einen eigenen Benutzer nur
für CertPilot:

1. In AutoDNS anmelden: <https://login.autodns.com/>.
2. In der **Benutzerverwaltung** einen neuen Benutzer anlegen, z. B.
   `certpilot`, mit langem Zufallspasswort.
3. **Rechte** so eng wie möglich setzen: nur DNS-Zonen anzeigen (suchen) und
   ändern. Domains registrieren, kündigen oder übertragen, Kontakte,
   Rechnungen und Benutzerverwaltung braucht CertPilot nicht.
4. **Zwei-Faktor-Anmeldung** für diesen Benutzer nicht einschalten: Die API
   kann keinen zweiten Faktor abfragen. Als Ausgleich, falls AutoDNS es für
   den Benutzer anbietet, den Zugriff auf die feste öffentliche IP-Adresse
   beschränken, unter der der CertPilot-Host ins Internet geht.

**Kontext:** Normale Kundenkonten arbeiten im Kontext `4`. Das ist in
CertPilot voreingestellt. Ein anderer Wert ist nur nötig, wenn InterNetX
oder dein Reseller ihn genannt hat.

## In CertPilot eintragen

**DNS-Zugänge → DNS-Zugang hinzufügen → AutoDNS (InterNetX)**

| Feld | Inhalt |
|---|---|
| Name | frei wählbar, z. B. „AutoDNS“ |
| API-Benutzer | der Benutzer von oben, z. B. `certpilot` |
| Passwort | sein Passwort (wird verschlüsselt gespeichert) |
| Kontext | `4` |

Danach **Verbindung testen**. CertPilot sucht dabei nur die DNS-Zonen und
verändert nichts. Im Erfolgsfall erscheinen alle Zonen, die der Benutzer
sieht. Die Domain, für die du Zertifikate willst, muss dabei sein.

Beim Zertifikat dann diesen DNS-Zugang wählen. Wildcards (`*.example.org`)
gehen wie bei den anderen Anbietern.

## Fehlerbehebung

| Meldung | Ursache und Lösung |
|---|---|
| „AutoDNS lehnt die Anmeldung ab“ | Benutzer oder Passwort falsch, Kontext falsch, Zwei-Faktor-Anmeldung am Benutzer eingeschaltet oder IP-Beschränkung passt nicht zur Adresse des CertPilot-Hosts. |
| „Anmeldung erfolgreich, aber der Benutzer sieht keine DNS-Zone“ | Dem Benutzer fehlen die Rechte für DNS-Zonen, oder die Zonen liegen in einem anderen Konto oder Kontext. |
| lego: „time limit exceeded“ beim Warten auf den TXT-Eintrag | Die Nameserver haben den Eintrag nach 10 Minuten noch nicht ausgeliefert. Prüfen, ob die Domain wirklich die AutoDNS-Nameserver nutzt: `dig NS example.org`. |
| „Keine Verbindung zu https://api.autodns.com/…“ | Der Docker-Host erreicht die API nicht (Firewall, DNS, Proxy). Test auf dem Host: `curl -sI https://api.autodns.com/v1/` |
