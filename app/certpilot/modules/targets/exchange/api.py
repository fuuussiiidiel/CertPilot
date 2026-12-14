"""Exchange-Verwaltung über zwei PowerShell-Sitzungen zum selben Server.

Warum zwei? Exchange-Cmdlets brauchen Zugriff aufs Active Directory. Über
WinRM (Port 5985) ist die Anmeldung eine Netzwerkanmeldung ohne Passwort auf
dem Server; das Exchange-Snap-in kann damit nicht weiter zum Domänencontroller
(„Doppel-Hop“, Fehler „Active Directory operation failed on . The supplied
credential … is invalid“). Deshalb:

- win: WinRM von Windows (/wsman, Port 5985). Nur Dinge ohne AD: Zertifikat in
  den Computerspeicher importieren, HTTPS-Bindung der Default Web Site lesen,
  Dienste neu starten. Kleine Skripte, Antwort als JSON.
- ex: der eigene Remoting-Endpunkt von Exchange im IIS (/PowerShell,
  Konfiguration Microsoft.Exchange), genau wie die Exchange-Verwaltungsshell.
  Dort führt Exchange die Cmdlets selbst aus (mit RBAC), der Zugriff aufs AD
  läuft über den Exchange-Server. Der Endpunkt kennt keine Skripte, nur
  einzelne Cmdlets mit Parametern.

Texte gehen in Skripte nur Base64-kodiert über ps_text() (Kennungen wie Thumbprints
nach Prüfung über ps_quote()), an Cmdlets nur
als Parameter (nichts wird ausgewertet).
"""

import base64
import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from certpilot.modules.common.winrm import SWITCH, WinRmError, prop, ps_quote, ps_text

PRELUDE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Out-CP($o) { ConvertTo-Json -InputObject $o -Depth 6 -Compress }
"""

# Fingerabdrücke der HTTPS-Bindungen werden bei jedem Aufruf frisch aus http.sys gelesen (netsh).
# Get-WebBinding liefert certificateHash aus dem Zwischenspeicher des WebAdministration-Moduls; der
# bleibt in einer PowerShell-Sitzung beim ersten Stand stehen, auch nachdem Exchange die Bindung
# umgestellt hat. CertPilot hätte dann eine gelungene Umstellung für gescheitert gehalten.
SSL_HASH_FUNCTION = r"""
  function Get-CpSslHash([string]$info, $flags) {
    if ($info -notmatch '^(.*):(\d+):(.*)$') { return '' }
    $ip = $Matches[1]; $port = $Matches[2]; $name = $Matches[3]
    if (([int]$flags -band 1) -and $name) { $out = & netsh http show sslcert "hostnameport=${name}:$port" }
    else {
      if (-not $ip -or $ip -eq '*') { $ip = '0.0.0.0' }
      $out = & netsh http show sslcert "ipport=${ip}:$port"
    }
    $m = [regex]::Match(($out | Out-String), '\b[0-9a-fA-F]{40}\b')
    if ($m.Success) { return $m.Value.ToUpper() }
    return ''
  }
"""

STATE_SCRIPT = SSL_HASH_FUNCTION + r"""
  Import-Module WebAdministration
  $iis = ''; $iisAny = ''; $backend = ''
  $bound = @()
  foreach ($site in @(Get-Website)) {
    foreach ($b in @($site.bindings.Collection | Where-Object { $_.protocol -eq 'https' })) {
      $info = [string]$b.bindingInformation
      $h = Get-CpSslHash $info $b.sslFlags
      if (-not $h) { continue }
      $bound += @{ site = [string]$site.name; binding = $info; thumbprint = $h }
      if ($site.name -eq 'Default Web Site' -and $info -match ':443:') {
        # Exchange stellt die Bindung für alle Adressen um („*:443:“ bzw. „:443:“)
        if (-not $iis -and $info -match '^(\*|):443:$') { $iis = $h }
        if (-not $iisAny) { $iisAny = $h }
      }
      if (-not $backend -and $site.name -eq 'Exchange Back End' -and $info -match ':444:') { $backend = $h }
    }
  }
  if (-not $iis) { $iis = $iisAny }
  $certs = @(Get-ChildItem Cert:\LocalMachine\My | ForEach-Object {
    @{ thumbprint = $_.Thumbprint.ToUpper(); name = [string]$_.FriendlyName; subject = [string]$_.Subject;
       not_after = $_.NotAfter.ToString('yyyy-MM-dd'); self_signed = ($_.Subject -eq $_.Issuer) } })
  Out-CP @{ computer = [string]$env:COMPUTERNAME; iis = $iis; backend = $backend; certs = $certs; bound = $bound;
            user = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
"""

SERVICE_NAMES = {"iis": "IIS", "smtp": "SMTP", "imap": "IMAP", "pop": "POP"}
# Microsoft.Exchange.Data.AllowedServices (Flags), falls Exchange die Dienste als Zahl liefert
ALLOWED_SERVICES = {1: "IMAP", 2: "POP", 4: "UM", 8: "IIS", 16: "SMTP", 32: "Federation", 64: "UMCallRouter"}
BACKEND_SITE = "Exchange Back End"

# iisreset, danach warten, bis IIS wieder antwortet (401 von /PowerShell heißt: IIS läuft).
IISRESET_SCRIPT = r"""
  $out = & "$env:windir\System32\iisreset.exe" /noforce 2>&1 | Out-String
  if ($LASTEXITCODE -ne 0) { throw "iisreset meldet Fehler $LASTEXITCODE`: $($out.Trim())" }
  $up = $false
  for ($i = 0; $i -lt 30 -and -not $up; $i++) {
    try {
      Invoke-WebRequest -UseBasicParsing -Uri 'http://localhost/PowerShell/' -TimeoutSec 10 | Out-Null
      $up = $true
    }
    catch {
      $r = $_.Exception.Response
      if ($r -and [int]$r.StatusCode -in 401, 403, 405) { $up = $true } else { Start-Sleep -Seconds 3 }
    }
  }
  Out-CP @{ up = $up; seconds = $i * 3 }
"""

BACKEND_SCRIPT = r"""
  Import-Module WebAdministration
  $b = Get-WebBinding -Name 'Exchange Back End' -Protocol https |
       Where-Object { $_.bindingInformation -like '*:444:*' } | Select-Object -First 1
  if (-not $b) { throw 'Die Site „Exchange Back End“ hat keine HTTPS-Bindung auf Port 444.' }
  if ([int]$b.sslFlags -band 1) {
    throw 'Die Bindung von „Exchange Back End“ nutzt SNI, das stellt CertPilot nicht um.'
  }
  $ip = ($b.bindingInformation -split ':')[0]
  if (-not $ip -or $ip -eq '*') { $ip = '0.0.0.0' }
  $path = "IIS:\SslBindings\$ip!444"
  $cert = Get-Item "Cert:\LocalMachine\My\$tp"
  $old = ''
  if (Test-Path $path) { $old = [string](Get-Item $path).Thumbprint; Remove-Item $path }
  try { $cert | New-Item $path | Out-Null }
  catch {
    if ($old) { Get-Item "Cert:\LocalMachine\My\$old" | New-Item $path | Out-Null }
    throw
  }
  Out-CP @{ backend = ([string](Get-Item $path).Thumbprint).ToUpper() }
"""
RESTART = {"imap": "MSExchangeIMAP4, MSExchangeIMAP4BE", "pop": "MSExchangePOP3, MSExchangePOP3BE"}


def wrap(body: str) -> str:
    return PRELUDE + "try {\n" + body + "\n} catch {\n  Out-CP @{ error = [string]$_.Exception.Message }\n}\n"


@dataclass
class ExCert:
    thumbprint: str
    name: str = ""
    subject: str = ""
    services: list[str] = field(default_factory=list)
    not_after: str = ""
    self_signed: bool = False

    @property
    def label(self) -> str:
        return f"„{self.name or self.subject or self.thumbprint}“ ({self.thumbprint[:8]}…)"


@dataclass
class ExState:
    iis: str = ""  # Thumbprint der HTTPS-Bindung von „Default Web Site“ (Port 443)
    smtp: str = ""  # Standardzertifikat für SMTP (InternalTransportCertificateThumbprint)
    imap: str = ""  # X509CertificateName der IMAP-Einstellungen
    pop: str = ""
    certs: list[ExCert] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # Hinweise, z. B. wenn Exchange-Antworten nicht lesbar sind
    backend: str = ""  # Thumbprint der HTTPS-Bindung von „Exchange Back End“ (Port 444)
    bound: list[tuple[str, str, str]] = field(default_factory=list)  # alle HTTPS-Bindungen: Site, Bindung, Thumbprint

    def cert(self, thumbprint: str) -> ExCert | None:
        return next((c for c in self.certs if c.thumbprint == thumbprint.upper()), None)


def parse_bound(value) -> list[tuple[str, str, str]]:
    """HTTPS-Bindungen aller IIS-Sites (Site, Bindung, Thumbprint)."""
    items = value if isinstance(value, list) else [value] if isinstance(value, dict) else []
    result = []
    for item in items:
        if isinstance(item, dict) and item.get("thumbprint"):
            result.append((str(item.get("site") or ""), str(item.get("binding") or ""),
                           str(item["thumbprint"]).upper()))
    return result


def parse_services(value) -> list[str]:
    """Dienste eines Exchange-Zertifikats: als Text („IIS, SMTP“) oder als Zahl (Flags)."""
    if value is None:
        return []
    if isinstance(value, bool):
        return []
    if isinstance(value, int):
        return [name for bit, name in ALLOWED_SERVICES.items() if value & bit]
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            return parse_services(int(text))
        return [part.strip() for part in text.split(",") if part.strip() and part.strip() != "None"]
    # pypsrp: Enum als Objekt mit Textform (to_string) und/oder Zahl (property_sets/value)
    text = getattr(value, "to_string", None)
    if isinstance(text, str) and text.strip():
        return parse_services(text)
    for number in [getattr(value, "value", None), *(getattr(value, "property_sets", None) or [])]:
        if isinstance(number, int) and not isinstance(number, bool):
            return parse_services(number)
    text = str(value)
    return [] if text.startswith("<") or text == "None" else parse_services(text)


def _text(value) -> str:
    return "" if value is None else str(value)


def _date(value) -> str:
    if isinstance(value, datetime):
        return value.strftime("%Y-%m-%d")
    return _text(value)[:10]


THUMBPRINT = re.compile(r"[0-9A-F]{40}")


def check_thumbprint(value: str) -> str:
    """Thumbprint (SHA-1, 40 Hex-Zeichen) in Großbuchstaben; alles andere ist ein Fehler."""
    text = str(value).strip().upper()
    if not THUMBPRINT.fullmatch(text):
        raise WinRmError(f"Ungültiger Thumbprint: {text[:60]!r}")
    return text


THUMBPRINT_IN_TEXT = re.compile(r"\[Thumbprint\]\s*([0-9A-Fa-f]{40})")


def parse_cert(obj) -> ExCert | None:
    """Ein Objekt von Get-ExchangeCertificate (deserialisiert von pypsrp)."""
    thumbprint = _text(prop(obj, "Thumbprint")).upper()
    if not thumbprint:
        # Notfalls aus der Textform (X509Certificate2.ToString: „[Thumbprint] …“)
        match = THUMBPRINT_IN_TEXT.search(_text(getattr(obj, "to_string", None) or obj))
        thumbprint = match.group(1).upper() if match else ""
    if not thumbprint:
        return None
    return ExCert(thumbprint, _text(prop(obj, "FriendlyName")), _text(prop(obj, "Subject")),
                  parse_services(prop(obj, "Services")), _date(prop(obj, "NotAfter")),
                  str(prop(obj, "IsSelfSigned")).lower() == "true")


def describe_object(obj) -> str:
    """Kurzbeschreibung eines unlesbaren Objekts für Hinweise (Typ und Eigenschaftsnamen, keine Werte)."""
    types = list(getattr(obj, "types", None) or [])
    names = sorted({*(getattr(obj, "adapted_properties", None) or {}),
                    *(getattr(obj, "extended_properties", None) or {})})
    shown = ", ".join(names[:15]) + (" …" if len(names) > 15 else "")
    return f"Typ {types[0] if types else type(obj).__name__}, Eigenschaften: {shown or 'keine'}"


def store_cert(data: dict) -> ExCert | None:
    thumbprint = _text(data.get("thumbprint")).upper()
    if not thumbprint:
        return None
    return ExCert(thumbprint, _text(data.get("name")), _text(data.get("subject")), [],
                  _text(data.get("not_after")), bool(data.get("self_signed")))


def parse_output(text: str) -> dict:
    """Letzte Zeile mit einem JSON-Objekt; {"error": …} wird zur Ausnahme."""
    for line in reversed(text.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                data = json.loads(line)
            except ValueError:
                continue
            if isinstance(data, dict):
                if data.get("error"):
                    raise WinRmError(f"Windows meldet: {data['error']}")
                return data
    raise WinRmError(f"Unerwartete Antwort vom Server: {text.strip()[:300] or '(leer)'}")


class ExchangeApi:
    """Befehle an einen Exchange-Server.

    win: Sitzung mit run(script) -> str (WinRM von Windows)
    ex:  Sitzung mit call(cmdlet, **parameter) -> list (Exchange-Endpunkt)
    """

    def __init__(self, win, ex):
        self.win, self.ex = win, ex
        self._server = ""

    def _script(self, body: str) -> dict:
        return parse_output(self.win.run(wrap(body)))

    @property
    def server(self) -> str:
        """Computername des Exchange-Servers (für -Server/-Identity)."""
        if not self._server:
            self._server = str(self._script(STATE_SCRIPT).get("computer") or "")
        return self._server

    def _first(self, cmdlet: str, **parameters):
        result = self.ex.call(cmdlet, **parameters)
        return result[0] if result else None

    def state(self) -> ExState:
        local = self._script(STATE_SCRIPT)
        self._server = str(local.get("computer") or self._server)
        certs, notes = self._certs(local)
        transport = self._first("Get-TransportService", Identity=self.server)
        imap = self._first("Get-ImapSettings", Server=self.server)
        pop = self._first("Get-PopSettings", Server=self.server)
        return ExState(_text(local.get("iis")).upper(),
                       _text(prop(transport, "InternalTransportCertificateThumbprint")).upper(),
                       _text(prop(imap, "X509CertificateName")), _text(prop(pop, "X509CertificateName")), certs,
                       notes, _text(local.get("backend")).upper(), parse_bound(local.get("bound")))

    def _certs(self, local: dict) -> tuple[list[ExCert], list[str]]:
        """Zertifikate aus dem Computerspeicher (WinRM), Dienste dazu von Exchange.

        Die Liste kommt aus Windows, weil das JSON von dort immer gleich aussieht.
        Exchange liefert nur, für welche Dienste ein Zertifikat eingeschaltet ist.
        """
        certs = [c for c in (store_cert(d) for d in local.get("certs") or [] if isinstance(d, dict)) if c]
        by_tp = {c.thumbprint: c for c in certs}
        notes: list[str] = []
        objects = self.ex.call("Get-ExchangeCertificate", Server=self.server)
        unreadable = []
        odd_services = None
        for obj in objects:
            ex = parse_cert(obj)
            if ex is None:
                unreadable.append(obj)
                continue
            raw = prop(obj, "Services")
            if not ex.services and raw is not None and str(raw).strip() not in ("", "None", "0"):
                odd_services = raw
            if ex.thumbprint in by_tp:
                by_tp[ex.thumbprint].services = ex.services
            else:
                certs.append(ex)
                by_tp[ex.thumbprint] = ex
        if unreadable:
            notes.append(f"{len(unreadable)} Antwort(en) von Get-ExchangeCertificate nicht lesbar, Dienste fehlen "
                         f"({describe_object(unreadable[0])}).")
        if odd_services is not None:
            notes.append("Die Dienste je Zertifikat sind von Exchange nicht lesbar (Wert: "
                         f"{type(odd_services).__name__}, {str(odd_services)[:40]!r}; "
                         f"{describe_object(odd_services)}). Die Bindungen von IIS und SMTP prüft CertPilot "
                         "trotzdem.")
        if certs and not objects:
            notes.append("Get-ExchangeCertificate liefert keine Zertifikate. Rechte prüfen (Rollengruppe "
                         "„Server Management“).")
        return certs, notes

    def info(self) -> dict:
        local = self._script(STATE_SCRIPT)
        self._server = str(local.get("computer") or "")
        server = self._first("Get-ExchangeServer", Identity=self.server)
        return {"computer": self._server, "user": local.get("user", ""),
                "fqdn": _text(prop(server, "Fqdn")), "version": _text(prop(server, "AdminDisplayVersion")),
                "state": self.state()}

    def import_pfx(self, pfx: bytes, password: str, friendly_name: str) -> str:
        """Schlüssel und Zertifikat in LocalMachine\\My, Zwischenzertifikate in LocalMachine\\CA (über WinRM)."""
        data = self._script(f"""
  $data = [Convert]::FromBase64String({ps_quote(base64.b64encode(pfx).decode())})
  $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet,PersistKeySet'
  $all = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
  $all.Import($data, {ps_text(password)}, $flags)
  $my = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
  $ca = New-Object Security.Cryptography.X509Certificates.X509Store('CA', 'LocalMachine')
  $my.Open('ReadWrite'); $ca.Open('ReadWrite')
  $tp = ''
  try {{
    foreach ($c in $all) {{
      if ($c.HasPrivateKey) {{ $c.FriendlyName = {ps_text(friendly_name)}; $my.Add($c); $tp = $c.Thumbprint }}
      elseif ($c.Subject -ne $c.Issuer) {{ $ca.Add($c) }}
    }}
  }} finally {{ $my.Close(); $ca.Close() }}
  if (-not $tp) {{ throw 'Die PFX-Datei enthält keinen privaten Schlüssel.' }}
  Out-CP @{{ thumbprint = $tp.ToUpper() }}
""")
        thumbprint = str(data.get("thumbprint") or "").upper()
        # Sieht Exchange das Zertifikat? (Sonst scheitert Enable-ExchangeCertificate mit einer unklaren Meldung.)
        self.ex.call("Get-ExchangeCertificate", Server=self.server, Thumbprint=thumbprint)
        return thumbprint

    def enable(self, thumbprint: str, services: list[str]) -> None:
        names = ", ".join(SERVICE_NAMES[s] for s in services)
        self.ex.call("Enable-ExchangeCertificate", Server=self.server, Thumbprint=thumbprint, Services=names,
                     Force=SWITCH)

    def set_mail_name(self, protocol: str, name: str) -> None:
        """IMAP/POP: X509CertificateName setzen (Exchange), Dienste neu starten, falls sie laufen (WinRM)."""
        cmdlet = "Set-ImapSettings" if protocol == "imap" else "Set-PopSettings"
        self.ex.call(cmdlet, Server=self.server, X509CertificateName=name)
        self._script(f"""
  Get-Service {RESTART[protocol]} -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -eq 'Running' }} |
    Restart-Service -Force
  Out-CP @{{ ok = $true }}
""")

    def set_backend(self, thumbprint: str) -> str:
        """HTTPS-Bindung der Site „Exchange Back End“ (Port 444) umstellen (über WinRM, http.sys)."""
        data = self._script(f"  $tp = {ps_quote(check_thumbprint(thumbprint))}\n" + BACKEND_SCRIPT)
        return _text(data.get("backend")).upper()

    def restart_iis(self) -> bool:
        """iisreset /noforce über WinRM. True, wenn IIS danach wieder antwortet.

        Danach ist die Sitzung am Exchange-Endpunkt (/PowerShell läuft im IIS)
        nicht mehr nutzbar: nur ganz am Ende aufrufen.
        """
        return bool(self._script(IISRESET_SCRIPT).get("up"))

    def remove(self, thumbprint: str) -> None:
        self.ex.call("Remove-ExchangeCertificate", Server=self.server, Thumbprint=thumbprint, Confirm=False)
