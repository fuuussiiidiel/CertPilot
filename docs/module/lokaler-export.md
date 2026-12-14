# Zielmodul: Lokaler Export

Modul: `lokaler_export`

Schreibt die Dateien eines Zertifikats im gewünschten Format in einen Ordner
auf dem Docker-Host:

```
/home/certpilot/data/export/<Ordner>/
```

Nützlich für Werkzeuge auf dem Host, die Zertifikate selbst abholen, oder um
Dateien von Hand zu verteilen.

## Voraussetzungen

Keine. Der Ordner wird bei Bedarf angelegt (Rechte 700, Eigentümer `certpilot`).
Die Dateien haben die Rechte 600. Lesen können sie also nur der Benutzer
`certpilot` und root. Ein Werkzeug auf dem Host muss daher als einer der beiden
laufen.

## Benötigte Rechte

Keine zusätzlichen.

## Konfigurationsfelder

**Ziel-Instanz**

| Feld | Bedeutung |
|---|---|
| Name | frei wählbar |
| Ordner | Unterordner von `data/export/`. Erlaubt sind Buchstaben, Ziffern, `.`, `-`, `_`, keine Unterordner. |

**Zuweisung** (kommt mit dem Arbeitspaket „Verteilung“)

| Feld | Bedeutung |
|---|---|
| Format | PEM einzeln, PEM Fullchain, PEM kombiniert, PKCS#12/PFX oder DER (siehe Seite **Module**) |
| Präfix für Dateinamen | optional, z. B. `example-org_` ergibt `example-org_fullchain.pem` |
| PFX-Passwort | nur für PKCS#12 (Pflicht) |
| PFX: alte Verschlüsselung | nur für ältere Windows-Systeme oder Geräte, die kein AES kennen |

## Ablauf

- **Verbindung testen:** prüft, ob der Ordner beschreibbar ist.
- **Trockenlauf:** zeigt, welche Dateien geschrieben würden, und verändert nichts.
- **Verteilen:** Vorhandene Dateien werden vorher unter `data/module/target/<id>/sicherungen/` gesichert, dann ersetzt. Geschrieben wird atomar, eine halb geschriebene Datei gibt es also nie.
- **Prüfen:** Die Dateien müssen vorhanden sein. PEM-Dateien müssen das neue Zertifikat enthalten (Vergleich des SHA-256-Fingerprints). PFX-Dateien werden mit dem Passwort geöffnet und nach Inhalt verglichen (Zertifikat, Kette, Schlüssel).
- **Rücksprung:** stellt die gesicherten Dateien wieder her und entfernt Dateien, die es vorher nicht gab. Das gilt auch, wenn das Schreiben mittendrin scheitert (z. B. Datenträger voll).

## Fehlerbehebung

| Meldung | Ursache und Lösung |
|---|---|
| „Ordner … ist nicht beschreibbar“ | Eigentümer von `/home/certpilot/data` prüfen: `ls -ln /home/certpilot/data`. Er muss zu `PUID` passen. |
| „Format konnte nicht erzeugt werden: Für PKCS#12 ist ein Passwort nötig“ | In der Zuweisung ein PFX-Passwort eintragen. |
