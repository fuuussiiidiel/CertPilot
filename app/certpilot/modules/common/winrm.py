"""PowerShell-Remoting (WinRM) zu Windows-Servern, nur mit Kerberos.

Für Ziele wie Exchange, die sich nur über PowerShell verwalten lassen. Es
wird kein zusätzlicher Dienst auf dem Windows-Server gebraucht: WinRM ist auf
Windows Server ab 2012 eingeschaltet und lauscht auf Port 5985 (HTTP).

Sicherheit:
  - Anmeldung ausschließlich per Kerberos. NTLM wird nicht angeboten, auch
    nicht als Rückfall (auth="kerberos" statt "negotiate").
  - Alle Nachrichten werden mit dem Kerberos-Sitzungsschlüssel verschlüsselt
    (encryption="always", AES). Ohne Verschlüsselung bricht die Verbindung ab.
  - Kerberos prüft auch den Server: Nur wer den Schlüssel des Computerkontos
    hat (SPN HTTP/<FQDN>), kann die Anmeldung annehmen.

Kerberos braucht keine Domänenmitgliedschaft des CertPilot-Hosts. Pro
Verbindung wird eine kleine krb5.conf mit Realm und (optional) Domänencontrollern
geschrieben. Das Ticket wird mit Benutzer und Passwort geholt und liegt nur
im Speicher.
"""

import base64
import ipaddress
import os
import tempfile
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

# KRB5_CONFIG gilt für den ganzen Prozess: immer nur ein Ziel gleichzeitig. RLock, weil ein Modul
# zwei Sitzungen zum selben Server ineinander öffnen darf (z. B. WinRM und den Exchange-Endpunkt).
_KRB5_LOCK = threading.RLock()

DEFAULT_CONFIGURATION = "Microsoft.PowerShell"


class WinRmError(Exception):
    """Verständliche Fehlermeldung für die Oberfläche."""


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return False
    return True


def realm_for(host: str, realm: str = "") -> str:
    """Kerberos-Realm: angegeben oder aus dem FQDN abgeleitet (Domäne in Großbuchstaben)."""
    if realm.strip():
        return realm.strip().upper()
    parts = host.strip().split(".", 1)
    return parts[1].upper() if len(parts) == 2 else ""


def principal(username: str, realm: str) -> str:
    """Benutzername als Kerberos-Principal: „certpilot“, „certpilot@domäne“ oder „DOMÄNE\\certpilot“."""
    name = username.strip()
    if "\\" in name:
        name = name.split("\\", 1)[1]
    if "@" in name:
        user, domain = name.rsplit("@", 1)
        return f"{user}@{domain.upper()}"
    return f"{name}@{realm}"


def split_list(value: str) -> list[str]:
    return [part.strip() for part in value.replace(";", ",").split(",") if part.strip()]


def krb5_conf(host: str, realm: str, kdcs: list[str]) -> str:
    """krb5.conf für genau diese Verbindung.

    rdns/dns_canonicalize_hostname aus: Der SPN wird genau aus dem eingetragenen
    FQDN gebildet, nicht aus einer Rückwärtsauflösung (die bei Split-DNS oft
    einen anderen Namen liefert). TCP statt UDP, weil AD-Tickets mit
    Gruppenmitgliedschaften für UDP oft zu groß sind.
    """
    domain = host.split(".", 1)[1].lower() if "." in host else ""
    lines = [
        "[libdefaults]",
        f"  default_realm = {realm}",
        "  dns_lookup_realm = false",
        f"  dns_lookup_kdc = {'false' if kdcs else 'true'}",
        "  rdns = false",
        "  dns_canonicalize_hostname = false",
        "  udp_preference_limit = 1",
        "  ticket_lifetime = 1h",
        "  forwardable = false",
        "",
        "[realms]",
        f"  {realm} = {{",
        *[f"    kdc = {kdc}" for kdc in kdcs],
        "  }",
        "",
        "[domain_realm]",
    ]
    if domain:
        lines += [f"  .{domain} = {realm}", f"  {domain} = {realm}"]
    lines.append(f"  {host.lower()} = {realm}")
    return "\n".join(lines) + "\n"


def explain(exc: BaseException, host: str, port: int, realm: str) -> str:
    """Übersetzt typische Fehler von Kerberos, HTTP und WinRM in einen Satz mit Lösungshinweis."""
    text = f"{type(exc).__name__}: {exc}"
    low = text.lower()
    if "clock skew" in low:
        return ("Kerberos: Die Uhrzeit von CertPilot und Domänencontroller weicht mehr als 5 Minuten ab. "
                "Zeitsynchronisation (NTP) auf dem Docker-Host prüfen.")
    if "cannot find kdc" in low or "cannot contact any kdc" in low or "cannot resolve network address for kdc" in low:
        return (f"Kerberos: Kein Domänencontroller für {realm} erreichbar (Port 88). Im Feld "
                "„Domänencontroller“ einen DC eintragen oder DNS/Firewall prüfen.")
    if "preauthentication failed" in low or "password incorrect" in low:
        return "Kerberos: Anmeldung abgelehnt – Passwort falsch."
    if "client not found in kerberos database" in low or "client's entry in database has expired" in low:
        return "Kerberos: Den Benutzer gibt es in der Domäne nicht (Benutzername und Realm prüfen)."
    if "revoked" in low or "account disabled" in low or "locked" in low:
        return "Kerberos: Das Benutzerkonto ist gesperrt oder deaktiviert."
    if "password has expired" in low:
        return "Kerberos: Das Passwort des Benutzers ist abgelaufen."
    if "server not found in kerberos database" in low:
        return (f"Kerberos: Zum Namen {host} gibt es keinen Dienst (SPN HTTP/{host}). Den vollständigen "
                "Namen des Servers eintragen, wie er im Active Directory steht, keine IP-Adresse und keinen Alias.")
    if "realm" in low and ("unknown" in low or "cannot find" in low):
        return f"Kerberos: Realm {realm} unbekannt. Realm (AD-Domäne in Großbuchstaben) prüfen."
    if "401" in low or "unauthorized" in low or "access is denied" in low or "zugriff verweigert" in low:
        return ("WinRM: Anmeldung angenommen, Zugriff aber verweigert. Der Benutzer muss lokaler Administrator "
                "auf dem Server sein (bzw. in „Remote Management Users“) und Kerberos muss am WinRM-Dienst "
                "erlaubt sein.")
    if "connecttimeout" in low or "timed out" in low or "timeout" in low:
        return f"WinRM: Keine Antwort von {host}:{port}. Firewall und WinRM-Dienst prüfen."
    if "connectionerror" in low or "connection refused" in low or "name or service not known" in low \
            or "failed to resolve" in low or "nodename nor servname" in low:
        return f"WinRM: Keine Verbindung zu {host}:{port} (Name nicht auflösbar oder Port geschlossen)."
    return f"WinRM: {text}"


class WinRmSession:
    """Eine geöffnete PowerShell-Sitzung. run() führt ein Skript aus und liefert die Ausgabe als Text."""

    def __init__(self, pool):
        self._pool = pool

    def run(self, script: str) -> str:
        from pypsrp.powershell import PowerShell

        ps = PowerShell(self._pool)
        ps.add_script(script)
        output = ps.invoke()
        text = "\n".join(str(item) for item in output if item is not None)
        if ps.had_errors and not text.strip():
            errors = [str(e) for e in ps.streams.error] or ["unbekannter Fehler"]
            raise WinRmError(f"PowerShell meldet: {errors[0]}")
        return text

    def call(self, cmdlet: str, **parameters) -> list:
        """Ein einzelnes Cmdlet mit Parametern (für Endpunkte ohne Skriptsprache, z. B. Exchange).

        Ein Parameter mit dem Wert SWITCH ist ein Schalter. Er wird ausdrücklich als
        -Name:$true übertragen: Ohne Wert (Nil) kam z. B. -Force am Exchange-Endpunkt
        nicht an, und Enable-ExchangeCertificate wollte nachfragen.
        Fehler des Cmdlets werden zu WinRmError.
        """
        from pypsrp.powershell import PowerShell

        ps = PowerShell(self._pool)
        ps.add_cmdlet(cmdlet)
        for name, value in parameters.items():
            if value is SWITCH:
                ps.add_parameter(name, True)
            else:
                ps.add_parameter(name, value)
        output = ps.invoke()
        if ps.had_errors:
            errors = [str(e) for e in ps.streams.error] or ["unbekannter Fehler"]
            raise WinRmError(f"{cmdlet}: {errors[0]}")
        return [item for item in output if item is not None]


SWITCH = object()  # Wert für Schalter-Parameter in WinRmSession.call, z. B. Force=SWITCH


def prop(obj, name: str, default=None):
    """Eigenschaft eines zurückgegebenen PowerShell-Objekts (pypsrp: adapted/extended properties)."""
    for attr in ("adapted_properties", "extended_properties"):
        values = getattr(obj, attr, None) or {}
        if name in values:
            return values[name]
        for key, value in values.items():  # PowerShell unterscheidet Groß/Klein nicht
            if isinstance(key, str) and key.lower() == name.lower():
                return value
    if isinstance(obj, dict):
        return obj.get(name, default)
    return getattr(obj, name, default)


class WinRm:
    """Verbindungsdaten. session() öffnet eine Sitzung (Kerberos, verschlüsselt).

    path/configuration_name: Standard ist WinRM von Windows (/wsman,
    Microsoft.PowerShell). Exchange hat einen eigenen Endpunkt im IIS
    (/PowerShell, Microsoft.Exchange), siehe Exchange-Modul.
    """

    def __init__(self, host: str, username: str, password: str, *, port: int = 5985, realm: str = "",
                 kdc: str = "", address: str = "", timeout: int = 120, path: str = "wsman",
                 configuration_name: str = DEFAULT_CONFIGURATION):
        self.host = host.strip()
        self.port = port
        self.realm = realm_for(self.host, realm)
        self.kdcs = split_list(kdc)
        self.username = principal(username, self.realm)
        self.password = password
        self.address = address.strip()
        self.timeout = timeout
        self.path = path
        self.configuration_name = configuration_name

    def problems(self) -> list[str]:
        errors = []
        if is_ip(self.host) or "." not in self.host:
            errors.append("Kerberos braucht den vollständigen Namen des Servers (FQDN, z. B. "
                          "exchange.ad.example.org), keine IP-Adresse. Eine abweichende Adresse für die "
                          "Verbindung gehört ins Feld „Verbindungsadresse“.")
        if not self.realm:
            errors.append("Kerberos-Realm fehlt (AD-Domäne, z. B. AD.EXAMPLE.ORG).")
        return errors

    @contextmanager
    def session(self) -> Iterator[WinRmSession]:
        problems = self.problems()
        if problems:
            raise WinRmError(problems[0])
        with _KRB5_LOCK, tempfile.TemporaryDirectory(prefix="certpilot-krb5-") as tmp:
            conf = Path(tmp) / "krb5.conf"
            conf.write_text(krb5_conf(self.host, self.realm, self.kdcs))
            saved = {key: os.environ.get(key) for key in ("KRB5_CONFIG", "KRB5CCNAME")}
            os.environ["KRB5_CONFIG"] = str(conf)
            os.environ["KRB5CCNAME"] = "MEMORY:certpilot"
            try:
                yield from self._open()
            finally:
                for key, value in saved.items():
                    if value is None:
                        os.environ.pop(key, None)
                    else:
                        os.environ[key] = value

    def _open(self) -> Iterator[WinRmSession]:
        try:
            from pypsrp.powershell import RunspacePool
            from pypsrp.wsman import WSMan
        except ImportError as exc:  # pragma: no cover - nur ohne die Bibliotheken
            raise WinRmError(f"PowerShell-Remoting ist in diesem Image nicht verfügbar ({exc}).") from exc
        wsman = WSMan(
            self.address or self.host, port=self.port, ssl=False, path=self.path,
            auth="kerberos", encryption="always",
            username=self.username, password=self.password,
            negotiate_hostname_override=self.host, negotiate_service="HTTP",
            connection_timeout=20, read_timeout=self.timeout + 10, operation_timeout=self.timeout,
        )
        try:
            pool = RunspacePool(wsman, configuration_name=self.configuration_name)
            pool.open()
        except WinRmError:
            raise
        except Exception as exc:  # noqa: BLE001 - Fehler kommen aus requests, spnego, gssapi und pypsrp
            wsman.close()
            raise WinRmError(explain(exc, self.host, self.port, self.realm)) from exc
        try:
            yield WinRmSession(pool)
        except WinRmError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise WinRmError(explain(exc, self.host, self.port, self.realm)) from exc
        finally:
            try:
                pool.close()
            except Exception:  # noqa: BLE001 - Aufräumen darf den eigentlichen Fehler nicht verdecken
                pass
            wsman.close()


# Zeichen, die PowerShell als einfaches Anführungszeichen liest: ' und die typografischen ‘ ’ ‚ ‛.
PS_SINGLE_QUOTES = ("'", "\u2018", "\u2019", "\u201a", "\u201b")


def ps_quote(value: str) -> str:
    """Text als PowerShell-String in einfachen Anführungszeichen (nichts wird ausgewertet).

    Jedes Zeichen, das PowerShell als einfaches Anführungszeichen liest, wird
    verdoppelt. Für Texte, die von außen kommen (z. B. aus einem importierten
    Zertifikat), besser ps_text() nehmen.
    """
    text = str(value)
    for quote in PS_SINGLE_QUOTES:
        text = text.replace(quote, quote * 2)
    return "'" + text + "'"


def ps_text(value: str) -> str:
    """PowerShell-Ausdruck für einen beliebigen Text, ohne ihn ins Skript zu schreiben.

    Der Text geht Base64-kodiert hinein (nur A–Z, a–z, 0–9, +, /, =) und wird
    erst in PowerShell wieder zu Text. Anführungszeichen, $, Backticks oder
    Zeilenumbrüche im Text können das Skript so nicht verändern.
    """
    encoded = base64.b64encode(str(value).encode("utf-8")).decode("ascii")
    return f"([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{encoded}')))"
