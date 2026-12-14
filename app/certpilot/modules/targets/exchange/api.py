"""Exchange-Verwaltung über PowerShell (Exchange-Snap-in) in einer WinRM-Sitzung.

Jede Methode schickt ein kleines Skript. Das Skript gibt genau ein JSON-Objekt
aus; Fehler fängt es selbst ab und meldet sie als {"error": "..."}.
Alle Werte aus CertPilot gehen über ps_quote() in das Skript (nur Text in
einfachen Anführungszeichen, nichts wird ausgewertet).
"""

import base64
import json
from dataclasses import dataclass, field

from certpilot.modules.common.winrm import WinRmError, ps_quote

PRELUDE = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function Out-CP($o) { ConvertTo-Json -InputObject $o -Depth 6 -Compress }
function Get-CPCerts {
  @(Get-ExchangeCertificate -Server $env:COMPUTERNAME | ForEach-Object {
    @{ thumbprint = [string]$_.Thumbprint; name = [string]$_.FriendlyName; subject = [string]$_.Subject;
       services = [string]$_.Services; not_after = $_.NotAfter.ToString('yyyy-MM-dd'); self_signed = [bool]$_.IsSelfSigned }
  })
}
function Get-CPState {
  Import-Module WebAdministration
  $b = Get-WebBinding -Name 'Default Web Site' -Protocol https |
       Where-Object { $_.bindingInformation -like '*:443:*' } | Select-Object -First 1
  $iis = ''
  if ($b) { $iis = [string]$b.certificateHash }
  $imap = ''; $pop = ''
  try { $imap = [string](Get-ImapSettings -Server $env:COMPUTERNAME).X509CertificateName } catch { }
  try { $pop = [string](Get-PopSettings -Server $env:COMPUTERNAME).X509CertificateName } catch { }
  @{ iis = $iis.ToUpper();
     smtp = ([string](Get-TransportService -Identity $env:COMPUTERNAME).InternalTransportCertificateThumbprint).ToUpper();
     imap = $imap; pop = $pop; certs = Get-CPCerts }
}
"""

SNAPIN = r"""
  if (-not (Get-Command Get-ExchangeCertificate -ErrorAction SilentlyContinue)) {
    Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn
  }
"""

SERVICE_NAMES = {"iis": "IIS", "smtp": "SMTP", "imap": "IMAP", "pop": "POP"}
RESTART = {"imap": "MSExchangeIMAP4, MSExchangeIMAP4BE", "pop": "MSExchangePOP3, MSExchangePOP3BE"}


def wrap(body: str) -> str:
    return PRELUDE + "try {\n" + SNAPIN + body + "\n} catch {\n  Out-CP @{ error = [string]$_.Exception.Message }\n}\n"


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

    def cert(self, thumbprint: str) -> ExCert | None:
        return next((c for c in self.certs if c.thumbprint == thumbprint.upper()), None)


def parse_services(value: str) -> list[str]:
    return [part.strip() for part in str(value or "").split(",") if part.strip() and part.strip() != "None"]


def parse_state(data: dict) -> ExState:
    certs = []
    for entry in data.get("certs") or []:
        if isinstance(entry, dict) and entry.get("thumbprint"):
            certs.append(ExCert(str(entry["thumbprint"]).upper(), str(entry.get("name") or ""),
                                str(entry.get("subject") or ""), parse_services(entry.get("services", "")),
                                str(entry.get("not_after") or ""), bool(entry.get("self_signed"))))
    return ExState(str(data.get("iis") or "").upper(), str(data.get("smtp") or "").upper(),
                   str(data.get("imap") or ""), str(data.get("pop") or ""), certs)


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
                    raise WinRmError(f"Exchange meldet: {data['error']}")
                return data
    raise WinRmError(f"Unerwartete Antwort vom Server: {text.strip()[:300] or '(leer)'}")


class ExchangeApi:
    """Befehle an einen Exchange-Server. session: Objekt mit run(script) -> str (WinRmSession)."""

    def __init__(self, session):
        self.session = session

    def _call(self, body: str) -> dict:
        return parse_output(self.session.run(wrap(body)))

    def info(self) -> dict:
        data = self._call(r"""
  $srv = Get-ExchangeServer -Identity $env:COMPUTERNAME
  $s = Get-CPState
  $s.computer = [string]$env:COMPUTERNAME
  $s.fqdn = [string]$srv.Fqdn
  $s.version = [string]$srv.AdminDisplayVersion
  $s.roles = [string]$srv.ServerRole
  $s.user = [Security.Principal.WindowsIdentity]::GetCurrent().Name
  Out-CP $s
""")
        data["state"] = parse_state(data)
        return data

    def state(self) -> ExState:
        return parse_state(self._call("  Out-CP (Get-CPState)"))

    def import_pfx(self, pfx: bytes, password: str, friendly_name: str) -> str:
        """Schlüssel und Zertifikat in LocalMachine\\My, Zwischenzertifikate in LocalMachine\\CA."""
        data = self._call(f"""
  $data = [Convert]::FromBase64String({ps_quote(base64.b64encode(pfx).decode())})
  $flags = [Security.Cryptography.X509Certificates.X509KeyStorageFlags]'MachineKeySet,PersistKeySet'
  $all = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
  $all.Import($data, {ps_quote(password)}, $flags)
  $my = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
  $ca = New-Object Security.Cryptography.X509Certificates.X509Store('CA', 'LocalMachine')
  $my.Open('ReadWrite'); $ca.Open('ReadWrite')
  $tp = ''
  try {{
    foreach ($c in $all) {{
      if ($c.HasPrivateKey) {{ $c.FriendlyName = {ps_quote(friendly_name)}; $my.Add($c); $tp = $c.Thumbprint }}
      elseif ($c.Subject -ne $c.Issuer) {{ $ca.Add($c) }}
    }}
  }} finally {{ $my.Close(); $ca.Close() }}
  if (-not $tp) {{ throw 'Die PFX-Datei enthält keinen privaten Schlüssel.' }}
  $null = Get-ExchangeCertificate -Server $env:COMPUTERNAME -Thumbprint $tp
  Out-CP @{{ thumbprint = $tp.ToUpper() }}
""")
        return str(data.get("thumbprint") or "").upper()

    def enable(self, thumbprint: str, services: list[str]) -> None:
        names = ", ".join(SERVICE_NAMES[s] for s in services)
        self._call(f"""
  Enable-ExchangeCertificate -Server $env:COMPUTERNAME -Thumbprint {ps_quote(thumbprint)} -Services {ps_quote(names)} -Force
  Out-CP @{{ ok = $true }}
""")

    def set_mail_name(self, protocol: str, name: str) -> None:
        """IMAP/POP: X509CertificateName setzen und die Dienste (falls sie laufen) neu starten."""
        cmdlet = "Set-ImapSettings" if protocol == "imap" else "Set-PopSettings"
        self._call(f"""
  {cmdlet} -Server $env:COMPUTERNAME -X509CertificateName {ps_quote(name)}
  Get-Service {RESTART[protocol]} -ErrorAction SilentlyContinue | Where-Object {{ $_.Status -eq 'Running' }} |
    Restart-Service -Force
  Out-CP @{{ ok = $true }}
""")

    def remove(self, thumbprint: str) -> None:
        self._call(f"""
  Remove-ExchangeCertificate -Server $env:COMPUTERNAME -Thumbprint {ps_quote(thumbprint)} -Confirm:$false
  Out-CP @{{ ok = $true }}
""")
