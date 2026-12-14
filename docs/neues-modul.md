# Neues Modul schreiben

Ein Modul bringt CertPilot bei, mit einer bestimmten Art von System zu
sprechen. Es gibt zwei Arten:

| Art | Ordner | Aufgabe | Beispiele |
|---|---|---|---|
| DNS-Modul | `app/certpilot/modules/dns/<name>/` | Zugangsdaten eines DNS-Anbieters an lego übergeben (ACME-Prüfung DNS-01) | `ionos`, `ovh` |
| Zielmodul | `app/certpilot/modules/targets/<name>/` | Zertifikat an ein System verteilen, prüfen, zurückrollen | `lokaler_export` |

**Ein neues Modul ist ein neuer Ordner. Am Kern wird nichts geändert.** Beim
Start findet CertPilot alle Ordner automatisch. Ordner, deren Name mit `_`
beginnt, werden übersprungen. Deshalb heißen die Vorlagen `_vorlage`.

## Schritt für Schritt

1. **Vorlage kopieren:**

   ```sh
   cp -r app/certpilot/modules/targets/_vorlage app/certpilot/modules/targets/proxmox
   ```

   Der Ordnername ist der technische Name des Moduls (Kleinbuchstaben, Ziffern, Unterstrich). Er wird in der Datenbank gespeichert und sollte sich später nicht mehr ändern.

2. **`__init__.py` anpassen:** den Importpfad auf den neuen Ordner ändern:

   ```python
   from certpilot.modules.targets.proxmox.module import Module
   ```

3. **`module.py` ausfüllen:** Klassenattribute, Felder und Methoden (siehe unten).
4. **Tests** in `test_module.py` im selben Ordner schreiben. Sie laufen automatisch mit `pytest`. `certpilot.testing.make_test_bundle()` liefert ein Testzertifikat mit Kette.
5. **Doku-Seite** anlegen: `docs/module/<name>.md` bzw. `docs/dns/<name>.md`, nach dem Muster der vorhandenen Seiten. Pflichtabschnitte: Voraussetzungen auf dem Zielsystem, benötigte Rechte, Konfigurationsfelder, Fehlerbehebung. Im Modul `docs = "module/<name>.md"` setzen.
6. **Changelog** ergänzen, dann Container neu bauen. Das Modul erscheint unter **Module** und in den Auswahllisten.

Ist ein Modul fehlerhaft (Syntaxfehler, fehlende Attribute …), läuft CertPilot
trotzdem weiter. Der Fehler steht dann oben auf der Seite **Module**.

## Felder beschreiben

Felder sind ein Pydantic-Modell, das von `ModuleConfig` erbt. Jedes Feld wird
mit `field()` beschrieben. Daraus entsteht automatisch das Formular:

```python
from typing import Literal
from certpilot.modules.fields import ModuleConfig, field

class Config(ModuleConfig):
    host: str = field("Hostname oder IP", "Adresse des Systems.", placeholder="pve.example.org")
    port: int = field("Port", default=8006, ge=1, le=65535)
    api_token: str = field("API-Token", "Mit minimalen Rechten, siehe Doku.", secret=True, min_length=1)
    verify_tls: bool = field("TLS-Zertifikat prüfen", default=True)
    mode: Literal["a", "b"] = field("Modus", default="a", choices={"a": "Variante A", "b": "Variante B"})
```

| Feldtyp | Formular |
|---|---|
| `str` | Textfeld |
| `str` mit `secret=True` | Passwortfeld. Wird verschlüsselt gespeichert, nie angezeigt und nie protokolliert. Beim Bearbeiten heißt „leer lassen“: Wert behalten. |
| `str` mit `widget="textarea"` | mehrzeiliges Feld |
| `str` mit `widget="format"` | Auswahl aus allen Zertifikatsformaten |
| `int` | Zahlenfeld (Grenzen mit `ge=`, `le=`) |
| `bool` | Ankreuzfeld |
| `Literal[...]` | Auswahlliste (Beschriftungen über `choices`) |

Ohne `default` ist ein Feld Pflicht. Weitere Prüfungen, die sich nicht über
den Typ ausdrücken lassen, gehören in `validate_config()`. Diese Methode gibt
eine Liste verständlicher Fehlermeldungen zurück.

## DNS-Modul

```python
class Module(DnsModule):
    name = "Hetzner DNS"                 # Anzeigename
    description = "DNS bei Hetzner."     # ein Satz
    version = "1.0"
    docs = "dns/hetzner.md"
    lego_provider = "hetzner"            # laut https://go-acme.github.io/lego/dns/
    Config = Config

    def lego_environment(self) -> dict[str, str]:
        return {"HETZNER_API_TOKEN": self.config.api_token}   # Variablen laut lego-Doku

    def test_connection(self) -> Result:   # optional, nur lesende Abfrage!
        ...
```

## Zielmodul

Ein Zielmodul hat zwei Feldgruppen:

- **`Config`:** Verbindung zu einer Ziel-Instanz (Host, Zugangsdaten). Eine Instanz, z. B. „Apache Reverse Proxy“, wird einmal angelegt.
- **`Assignment`:** Was mit einem Zertifikat auf dieser Instanz passiert (Pfade, Format, zu belegende Dienste). Eine Instanz kann mehrere Zuweisungen haben, z. B. Zertifikat A für den Admin-Login und Zertifikat B für einen Reverse Proxy.

| Methode | Aufgabe | Darf verändern? |
|---|---|---|
| `validate_config()` / `validate_assignment(a)` | zusätzliche Prüfungen | nein |
| `test_connection()` | Verbindung, Anmeldung und Rechte prüfen | **nein** |
| `deploy(bundle, a, dry_run)` | Alten Stand sichern, Zertifikat verteilen, Dienst neu laden. Bei `dry_run=True` nur prüfen. Gibt `DeployResult(..., backup={...})` zurück. | ja (außer im Trockenlauf) |
| `verify(bundle, a)` | Prüfen, ob das Ziel das neue Zertifikat ausliefert (z. B. TLS-Abfrage, Vergleich mit `bundle.fingerprint_sha256`) | nein |
| `rollback(backup, a)` | Den in `deploy` gesicherten Stand wiederherstellen | ja |
| `cleanup(bundle, a)` | Beim Löschen einer Zuweisung auf Wunsch die eigenen Dateien und den dadurch leeren Ordner entfernen. Nie fremde Dateien, kein Neuladen von Diensten. `bundle` ist die zuletzt verteilte Version (für die Dateinamen) oder `None`. Gibt es nichts (mehr) zu entfernen, ist das ein Erfolg. | ja |

`supports_dry_run`, `supports_rollback` und `supports_cleanup` geben an, was
das Modul kann. Ohne `supports_cleanup` werden Zuweisungen nur in CertPilot
gelöscht.

**Das Zertifikat** kommt als `CertificateBundle` mit `cert_pem`, `chain_pem`,
`key_pem`, `fullchain_pem`, `names`, `not_after` und `fingerprint_sha256`.
Dateien im gewünschten Format liefert die Formatbibliothek:

```python
from certpilot.core import formats
files = formats.render("pem_fullchain", bundle)        # {"fullchain.pem": b"...", "privkey.pem": b"..."}
files = formats.render("pkcs12", bundle, {"password": "…"})
```

**Hilfen für Module** liegen in `app/certpilot/modules/common/`:

| Datei | Inhalt |
|---|---|
| `http.py` | einfache JSON-HTTP-Aufrufe mit Zeitlimit |
| `files.py` | atomares Schreiben mit Rechten 600, Sicherung und Wiederherstellung von Dateien |

Jede Instanz hat einen eigenen Arbeitsordner: `self.context.work_dir`
(`data/module/<art>/<id>/`), z. B. für Sicherungen.

## Grundregeln

- **Minimale Rechte:** Nur verlangen, was wirklich nötig ist, und in der Doku-Seite genau beschreiben.
- **Geheimnisse** nie in Meldungen, `details` oder Logs schreiben.
- **Fehler verständlich melden:** `Result(False, "…")` mit einem Satz, der sagt, was falsch ist und wie man es behebt. Unerwartete Ausnahmen fängt der Kern ab und zeigt sie an.
- **Offizielle Doku verwenden:** API und Befehle des Herstellers nachlesen, nicht raten. Quelle in der Doku-Seite verlinken.

## Formate ergänzen

Ein neues Zertifikatsformat ist eine neue Datei in `app/certpilot/core/formats/`:

```python
from certpilot.core.formats import Format, register

register(Format(
    id="mein_format",
    name="Mein Format",
    description="Wofür es gedacht ist.",
    render=lambda bundle, options: {"datei.ext": b"..."},
))
```
