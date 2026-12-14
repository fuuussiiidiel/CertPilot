"""Verbindung zur Kommandozeile (CLI) einer Securepoint UTM per SSH.

Zwei Wege, Befehle zu schicken:

json()  – über den JSON-Modus der CLI: auf der Standardeingabe erst
          „cli json“, dann eine Zeile {"module", "command", "arguments"}.
          Die UTM antwortet mit {"result": {"code": 200, "content": …}}.
          Nur so lassen sich Zertifikate importieren: PEM-Text mit
          Zeilenumbrüchen passt nicht in eine getippte CLI-Zeile, als
          JSON-Zeichenkette mit \\n aber schon.
text()  – ein einzelner CLI-Befehl in Textform, z. B.
          extc value set application "webserver" variable "WEBUI_CERT_ID" value "12".
          Fehler beginnen in der Ausgabe mit „-- “.

Anmeldung: als Admin-Benutzer (Gruppe „Firewall Administrator“) mit
Passwort; er landet direkt in der CLI. Als root mit dem SSH-Schlüssel von
CertPilot; root landet in einer Linux-Shell, die CLI wird dann mit spcli
gestartet.

In Tests wird statt UtmCli ein Nachbau (FakeUtm in test_module.py) benutzt.
"""

import io
import json
import socket
import time
from pathlib import Path
from typing import Any, Protocol

import paramiko

from certpilot.modules.common.ssh import RemoteError, open_client

COMMAND_TIMEOUT = 90


class UtmError(Exception):
    """Fehlermeldung der UTM (oder der Verbindung), verständlich formuliert."""


class UtmConnection(Protocol):
    host_key_fingerprint: str
    new_host_key: bool

    def json(self, module: str, command: list[str], arguments: dict[str, Any] | None = None) -> Any:
        """Führt einen Befehl im JSON-Modus aus und gibt result.content zurück."""

    def text(self, command: str) -> str:
        """Führt einen Befehl in Textform aus und gibt die Ausgabe zurück."""

    def close(self) -> None: ...


class UtmCli:
    """UtmConnection über SSH (Paramiko)."""

    def __init__(self, host: str, port: int, username: str, known_hosts: Path, *, password: str = "",
                 private_key_pem: str = "", learn_host_key: bool = False):
        self.root = username == "root"
        try:
            if self.root:
                if not private_key_pem:
                    raise UtmError("Für root wird der SSH-Schlüssel von CertPilot gebraucht.")
                self._client, self.host_key_fingerprint, self.new_host_key = open_client(
                    host, port, username, known_hosts, learn_host_key,
                    pkey=paramiko.Ed25519Key(file_obj=io.StringIO(private_key_pem)),
                    auth_hint="Ist der öffentliche Schlüssel von CertPilot auf der UTM eingetragen und aktiviert "
                              "(system ssh pubkey …, GLOB_SSH_PUBKEY_AUTH)?")
            else:
                self._client, self.host_key_fingerprint, self.new_host_key = open_client(
                    host, port, username, known_hosts, learn_host_key, password=password,
                    auth_hint="Stimmt das Passwort, und ist der Benutzer in einer Gruppe mit der Berechtigung "
                              "„Firewall Administrator“?")
        except RemoteError as exc:
            raise UtmError(str(exc)) from None

    # --- Befehle ---

    def json(self, module: str, command: list[str], arguments: dict[str, Any] | None = None) -> Any:
        payload = json.dumps({"module": module, "command": command, "arguments": arguments or {}})
        output = self._stdin(["cli json", payload])
        return parse_json_answer(output, f"{module} {' '.join(command)}")

    def text(self, command: str) -> str:
        if self.root:
            output = self._stdin([command])
        else:
            output = self._exec(command)
        for line in output.splitlines():
            if line.startswith("-- "):
                raise UtmError(f"„{command}“: {line[3:].strip()}")
        return output

    # --- Kanäle ---

    def _exec(self, command: str) -> str:
        try:
            channel = self._client.get_transport().open_session()
            channel.settimeout(COMMAND_TIMEOUT)
            channel.exec_command(command)
            return _read_all(channel)
        except (paramiko.SSHException, socket.timeout, TimeoutError) as exc:
            raise UtmError(f"Befehl „{command}“ fehlgeschlagen: {exc}") from None

    def _stdin(self, lines: list[str]) -> str:
        """Schickt Zeilen auf die Standardeingabe der CLI (ohne Terminal, wie „ssh -T“)."""
        try:
            channel = self._client.get_transport().open_session()
            channel.settimeout(COMMAND_TIMEOUT)
            if self.root:
                channel.exec_command("spcli")
            else:
                channel.invoke_shell()
            channel.sendall(("\n".join(lines) + "\n").encode())
            channel.shutdown_write()
            return _read_all(channel)
        except (paramiko.SSHException, socket.timeout, TimeoutError) as exc:
            raise UtmError(f"Befehl an die UTM fehlgeschlagen: {exc}") from None

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def _read_all(channel: paramiko.Channel) -> str:
    chunks = []
    deadline = time.monotonic() + COMMAND_TIMEOUT
    while True:
        data = channel.recv(65536)
        if not data:
            break
        chunks.append(data)
        if time.monotonic() > deadline:
            raise TimeoutError("keine vollständige Antwort")
    while channel.recv_stderr_ready():
        chunks.append(channel.recv_stderr(65536))
    channel.close()
    return b"".join(chunks).decode("utf-8", "replace")


def parse_json_answer(output: str, what: str) -> Any:
    """Liest die JSON-Antwort der CLI. Wirft UtmError, wenn code nicht 200 ist."""
    start, end = output.find("{"), output.rfind("}")
    if start < 0 or end < start:
        text = output.strip().splitlines()[-1] if output.strip() else "keine Ausgabe"
        raise UtmError(f"„{what}“: keine JSON-Antwort ({text[:200]})")
    try:
        data = json.loads(output[start:end + 1])
    except ValueError as exc:
        raise UtmError(f"„{what}“: Antwort nicht lesbar ({exc})") from None
    result = data.get("result", {}) if isinstance(data, dict) else {}
    if result.get("code") != 200:
        message = result.get("message") or result.get("status") or "unbekannter Fehler"
        raise UtmError(f"„{what}“: {message}")
    return result.get("content", [])
