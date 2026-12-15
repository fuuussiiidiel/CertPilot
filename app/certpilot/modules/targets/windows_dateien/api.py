"""PowerShell-Skripte des Moduls „Windows-Server (Dateien)“.

Alle Pfade und Namen gehen Base64-kodiert in die Skripte (ps_text), Dateiinhalte
ebenfalls. Nichts, was im Formular steht, kann die Skripte verändern. Jedes
Skript gibt genau eine JSON-Zeile aus.

Die Datei-Skripte laufen auch unter PowerShell 7 auf Linux (siehe test_api.py),
deshalb nur .NET-Aufrufe, die es überall gibt. Nur die Dienst-Skripte
(Get-Service, Restart-Service) brauchen Windows.
"""

import base64
import json

from certpilot.modules.common.winrm import WinRmError, ps_text

# So lange wartet CertPilot, bis ein neu gestarteter Dienst wieder „Running“ meldet.
SERVICE_WAIT_SECONDS = 90
# Endung der temporären Datei beim Schreiben (danach umbenannt).
TEMP_SUFFIX = ".certpilot-neu"

_HEAD = "$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n"


def _list(values: list[str]) -> str:
    return "@(" + ", ".join(ps_text(v) for v in values) + ")" if values else "@()"


def _b64(data: bytes) -> str:
    # Base64 enthält nur A–Z, a–z, 0–9, +, / und =: sicher in einfachen Anführungszeichen.
    return "'" + base64.b64encode(data).decode("ascii") + "'"


def read_script(paths: list[str]) -> str:
    return _HEAD + f"""$result = @()
foreach ($p in {_list(paths)}) {{
  if ([IO.File]::Exists($p)) {{
    $result += [pscustomobject]@{{ path = $p; data = [Convert]::ToBase64String([IO.File]::ReadAllBytes($p)) }}
  }} else {{
    $result += [pscustomobject]@{{ path = $p; data = $null }}
  }}
}}
ConvertTo-Json -InputObject @($result) -Compress -Depth 3
"""


def probe_script(directory: str) -> str:
    """Was beim Verteilen passieren würde: fehlende Ordner, Schreibrecht im nächsten vorhandenen Ordner."""
    return _HEAD + f"""$d = {ps_text(directory)}
$missing = @()
$cur = $d
while ($cur -and -not [IO.Directory]::Exists($cur)) {{
  $missing += $cur
  $parent = [IO.Path]::GetDirectoryName($cur)
  if ($parent -eq $cur) {{ break }}
  $cur = $parent
}}
$writable = $false
$why = ''
if ($cur -and [IO.Directory]::Exists($cur)) {{
  $probe = [IO.Path]::Combine($cur, '.certpilot-schreibtest-' + [Guid]::NewGuid().ToString('N'))
  try {{
    [IO.File]::WriteAllBytes($probe, [byte[]]@(111, 107))
    [IO.File]::Delete($probe)
    $writable = $true
  }} catch {{ $why = $_.Exception.Message }}
}} else {{ $why = 'Laufwerk oder Ordner nicht vorhanden' }}
[array]::Reverse($missing)
ConvertTo-Json -InputObject ([pscustomobject]@{{ existing = $cur; missing = @($missing); writable = $writable;
  error = $why }}) -Compress -Depth 3
"""


def make_dirs_script(directory: str) -> str:
    return _HEAD + f"""$d = {ps_text(directory)}
$missing = @()
$cur = $d
while ($cur -and -not [IO.Directory]::Exists($cur)) {{
  $missing += $cur
  $parent = [IO.Path]::GetDirectoryName($cur)
  if ($parent -eq $cur) {{ break }}
  $cur = $parent
}}
[array]::Reverse($missing)
foreach ($m in $missing) {{ [void][IO.Directory]::CreateDirectory($m) }}
ConvertTo-Json -InputObject @($missing) -Compress
"""


def write_script(files: dict[str, bytes]) -> str:
    """Schreibt jede Datei erst daneben und ersetzt dann die alte (Rechte der alten Datei bleiben)."""
    lines = [_HEAD + "$written = @()"]
    for path, data in files.items():
        lines.append(f"""$p = {ps_text(path)}
$tmp = $p + '{TEMP_SUFFIX}'
[IO.File]::WriteAllBytes($tmp, [Convert]::FromBase64String({_b64(data)}))
if ([IO.File]::Exists($p)) {{ [IO.File]::Replace($tmp, $p, [NullString]::Value) }} else {{ [IO.File]::Move($tmp, $p) }}
$written += $p""")
    lines.append("ConvertTo-Json -InputObject @($written) -Compress")
    return "\n".join(lines) + "\n"


def remove_files_script(paths: list[str]) -> str:
    return _HEAD + f"""$removed = @()
foreach ($p in {_list(paths)}) {{
  foreach ($f in @($p, ($p + '{TEMP_SUFFIX}'))) {{
    if ([IO.File]::Exists($f)) {{ [IO.File]::Delete($f); $removed += $f }}
  }}
}}
ConvertTo-Json -InputObject @($removed) -Compress
"""


def remove_empty_dirs_script(directories: list[str]) -> str:
    """Entfernt die Ordner (tiefste zuerst angeben), aber nur, wenn sie leer sind."""
    return _HEAD + f"""$removed = @()
foreach ($d in {_list(directories)}) {{
  if ([IO.Directory]::Exists($d) -and @([IO.Directory]::GetFileSystemEntries($d)).Count -eq 0) {{
    [IO.Directory]::Delete($d); $removed += $d
  }}
}}
ConvertTo-Json -InputObject @($removed) -Compress
"""


INFO_SCRIPT = _HEAD + """$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$admin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
  [Security.Principal.WindowsBuiltInRole]::Administrator)
ConvertTo-Json -InputObject ([pscustomobject]@{ computer = $env:COMPUTERNAME; user = $id.Name; admin = $admin;
  version = $PSVersionTable.PSVersion.ToString() }) -Compress
"""


def _find_service(name: str) -> str:
    # -Name zuerst, dann der Anzeigename. Platzhalter (*, ?, [) lässt die Prüfung des Formulars nicht zu.
    return f"""$n = {ps_text(name)}
$s = Get-Service -Name $n -ErrorAction SilentlyContinue
if (-not $s) {{ $s = Get-Service -DisplayName $n -ErrorAction SilentlyContinue }}
if (-not $s) {{ throw "Dienst nicht gefunden: $n" }}
$s = @($s)[0]
"""


def service_script(name: str) -> str:
    return _HEAD + _find_service(name) + """ConvertTo-Json -InputObject ([pscustomobject]@{ name = $s.Name;
  display = $s.DisplayName; status = [string]$s.Status }) -Compress
"""


def restart_script(name: str) -> str:
    return _HEAD + _find_service(name) + f"""Restart-Service -InputObject $s -Force
$s.Refresh()
$s.WaitForStatus('Running', [TimeSpan]::FromSeconds({SERVICE_WAIT_SECONDS}))
$s.Refresh()
ConvertTo-Json -InputObject ([pscustomobject]@{{ name = $s.Name; display = $s.DisplayName;
  status = [string]$s.Status }}) -Compress
"""


def parse(output: str):
    """Letzte JSON-Zeile der Ausgabe."""
    lines = [line for line in output.strip().splitlines() if line.strip()]
    if not lines:
        raise WinRmError("PowerShell lieferte keine Antwort.")
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        raise WinRmError(f"Unerwartete Antwort von PowerShell: {lines[-1][:200]}") from exc


def _as_list(value) -> list:
    # PowerShell 5.1 macht aus einem Array mit einem Element bei ConvertTo-Json manchmal ein einzelnes Objekt.
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


class WindowsFiles:
    """Dateien und Dienste auf einem Windows-Server, über eine geöffnete PowerShell-Sitzung."""

    def __init__(self, session):
        self.session = session

    def info(self) -> dict:
        return parse(self.session.run(INFO_SCRIPT))

    def read(self, paths: list[str]) -> dict[str, bytes | None]:
        result = {}
        for item in _as_list(parse(self.session.run(read_script(paths)))):
            data = item.get("data")
            result[item["path"]] = base64.b64decode(data) if data is not None else None
        return result

    def probe(self, directory: str) -> dict:
        answer = parse(self.session.run(probe_script(directory)))
        answer["missing"] = _as_list(answer.get("missing"))
        return answer

    def make_dirs(self, directory: str) -> list[str]:
        return [str(d) for d in _as_list(parse(self.session.run(make_dirs_script(directory))))]

    def write(self, files: dict[str, bytes]) -> list[str]:
        return [str(p) for p in _as_list(parse(self.session.run(write_script(files))))]

    def remove_files(self, paths: list[str]) -> list[str]:
        return [str(p) for p in _as_list(parse(self.session.run(remove_files_script(paths))))]

    def remove_empty_dirs(self, directories: list[str]) -> list[str]:
        return [str(d) for d in _as_list(parse(self.session.run(remove_empty_dirs_script(directories))))]

    def service(self, name: str) -> dict:
        return parse(self.session.run(service_script(name)))

    def restart(self, name: str) -> dict:
        return parse(self.session.run(restart_script(name)))
