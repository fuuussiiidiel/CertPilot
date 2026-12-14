"""SSH-Verbindung zu Linux-Servern (über die Bibliothek Paramiko).

Zielmodule arbeiten gegen die kleine Schnittstelle RemoteHost (Befehl
ausführen, Datei lesen/schreiben/löschen). SshHost setzt sie per SSH und SFTP
um. In Tests wird stattdessen ein lokaler Ersatz verwendet
(certpilot.testing.LocalHost), sodass die Modullogik ohne SSH-Server
prüfbar ist.

Server-Schlüssel: Beim ersten Verbindungstest wird der Schlüssel des Servers
gelernt und in known_hosts im Arbeitsordner der Ziel-Instanz gespeichert
(„Trust on first use“, wie bei ssh). Danach wird jede Verbindung mit einem
anderen Schlüssel abgelehnt.
"""

import io
import posixpath
import shlex
import socket
import stat
from pathlib import Path
from typing import Protocol

import paramiko

CONNECT_TIMEOUT = 15
COMMAND_TIMEOUT = 120
# Normale Benutzer haben per SSH oft kein /usr/sbin im Suchpfad (Debian), dort liegen aber
# apache2ctl, nginx, postfix … Deshalb wird der Suchpfad vor jedem Befehl ergänzt.
PATH_PREFIX = 'PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"; '


class RemoteError(Exception):
    """Verständliche Fehlermeldung für Oberfläche und Protokoll."""


class RemoteHost(Protocol):
    def run(self, command: str, timeout: int = COMMAND_TIMEOUT) -> tuple[int, str]:
        """Führt einen Befehl aus. Gibt (Rückgabewert, Ausgabe von stdout+stderr) zurück."""

    def read_file(self, path: str) -> tuple[bytes, int] | None:
        """(Inhalt, Rechte) oder None, wenn die Datei nicht existiert."""

    def write_file(self, path: str, data: bytes, mode: int, group: str = "") -> None:
        """Schreibt atomar: temporäre Datei, Rechte/Gruppe setzen, dann umbenennen."""

    def remove(self, path: str) -> None: ...

    def dir_exists(self, path: str) -> bool:
        """True, wenn es den Ordner gibt."""

    def list_dir(self, path: str) -> list[str] | None:
        """Namen im Ordner oder None, wenn es den Ordner nicht gibt."""

    def make_dir(self, path: str, mode: int, group: str = "") -> None:
        """Legt einen einzelnen Ordner an (der übergeordnete muss existieren)."""

    def remove_dir(self, path: str) -> None:
        """Entfernt einen leeren Ordner."""

    def close(self) -> None: ...


class SshHost:
    """RemoteHost über SSH (Befehle) und SFTP (Dateien)."""

    def __init__(self, host: str, port: int, username: str, private_key_pem: str, known_hosts: Path,
                 learn_host_key: bool = False):
        self.address = f"{username}@{host}:{port}"
        self._client, self.host_key_fingerprint, self.new_host_key = open_client(
            host, port, username, known_hosts, learn_host_key,
            pkey=paramiko.Ed25519Key(file_obj=io.StringIO(private_key_pem)),
            auth_hint=f"Ist der öffentliche Schlüssel von CertPilot in ~{username}/.ssh/authorized_keys eingetragen?")
        self._sftp = self._client.open_sftp()

    def run(self, command: str, timeout: int = COMMAND_TIMEOUT) -> tuple[int, str]:
        try:
            _stdin, stdout, stderr = self._client.exec_command(PATH_PREFIX + command, timeout=timeout)
            output = stdout.read() + stderr.read()
            code = stdout.channel.recv_exit_status()
        except (paramiko.SSHException, socket.timeout, TimeoutError) as exc:
            raise RemoteError(f"Befehl „{command}“ fehlgeschlagen: {exc}") from None
        return code, output.decode("utf-8", "replace").strip()

    def read_file(self, path: str) -> tuple[bytes, int] | None:
        try:
            mode = stat.S_IMODE(self._sftp.stat(path).st_mode)
            with self._sftp.open(path, "rb") as f:
                return f.read(), mode
        except FileNotFoundError:
            return None
        except PermissionError:
            raise RemoteError(f"Keine Leserechte für {path}.") from None

    def write_file(self, path: str, data: bytes, mode: int, group: str = "") -> None:
        tmp = posixpath.join(posixpath.dirname(path), f".{posixpath.basename(path)}.certpilot-neu")
        try:
            with self._sftp.open(tmp, "wb") as f:
                f.write(data)
            self._sftp.chmod(tmp, mode)
            if group:
                code, out = self.run(f"chgrp -- {shlex.quote(group)} {shlex.quote(tmp)}")
                if code != 0:
                    self._sftp.remove(tmp)
                    raise RemoteError(f"Gruppe {group} konnte nicht gesetzt werden: {out}")
            self._sftp.posix_rename(tmp, path)
        except FileNotFoundError:
            raise RemoteError(f"Ordner {posixpath.dirname(path)} existiert nicht.") from None
        except PermissionError:
            raise RemoteError(f"Keine Schreibrechte für {posixpath.dirname(path)}.") from None

    def remove(self, path: str) -> None:
        try:
            self._sftp.remove(path)
        except FileNotFoundError:
            pass
        except PermissionError:
            raise RemoteError(f"Keine Rechte, {path} zu löschen.") from None

    def dir_exists(self, path: str) -> bool:
        try:
            return stat.S_ISDIR(self._sftp.stat(path).st_mode)
        except FileNotFoundError:
            return False
        except PermissionError:
            raise RemoteError(f"Keine Rechte, {path} zu prüfen.") from None

    def list_dir(self, path: str) -> list[str] | None:
        try:
            if not stat.S_ISDIR(self._sftp.stat(path).st_mode):
                raise RemoteError(f"{path} ist kein Ordner.")
            return sorted(self._sftp.listdir(path))
        except FileNotFoundError:
            return None
        except PermissionError:
            raise RemoteError(f"Keine Leserechte für den Ordner {path}.") from None

    def make_dir(self, path: str, mode: int, group: str = "") -> None:
        try:
            self._sftp.mkdir(path, mode)
            self._sftp.chmod(path, mode)  # mkdir berücksichtigt die umask des Servers
        except PermissionError:
            raise RemoteError(f"Ordner {path} konnte nicht angelegt werden: keine Schreibrechte in "
                              f"{posixpath.dirname(path)}.") from None
        except OSError as exc:
            raise RemoteError(f"Ordner {path} konnte nicht angelegt werden: {exc}") from None
        if group:
            code, out = self.run(f"chgrp -- {shlex.quote(group)} {shlex.quote(path)}")
            if code != 0:
                raise RemoteError(f"Gruppe {group} für {path} konnte nicht gesetzt werden: {out}")

    def remove_dir(self, path: str) -> None:
        try:
            self._sftp.rmdir(path)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise RemoteError(f"Ordner {path} konnte nicht entfernt werden: {exc}") from None

    def close(self) -> None:
        self._client.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def open_client(host: str, port: int, username: str, known_hosts: Path, learn_host_key: bool = False, *,
                pkey: paramiko.PKey | None = None, password: str | None = None,
                auth_hint: str = "") -> tuple[paramiko.SSHClient, str, bool]:
    """Baut eine SSH-Verbindung auf und prüft den Server-Schlüssel gegen known_hosts.

    Anmeldung mit Schlüssel (pkey) oder Passwort; beim Passwort beantwortet
    Paramiko auch eine Abfrage per „keyboard-interactive“ (z. B. Securepoint).
    Gibt (Client, Fingerprint des Server-Schlüssels, Schlüssel neu gespeichert) zurück.
    """
    client = paramiko.SSHClient()
    if known_hosts.exists():
        client.load_host_keys(str(known_hosts))
    name = host if port == 22 else f"[{host}]:{port}"
    already_known = client.get_host_keys().lookup(name) is not None
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy() if learn_host_key else paramiko.RejectPolicy())
    try:
        client.connect(
            hostname=host, port=port, username=username, pkey=pkey, password=password,
            timeout=CONNECT_TIMEOUT, banner_timeout=CONNECT_TIMEOUT, auth_timeout=CONNECT_TIMEOUT,
            allow_agent=False, look_for_keys=False,
        )
    except paramiko.BadHostKeyException:
        raise RemoteError(
            f"Der Server-Schlüssel von {host} hat sich geändert! Möglicherweise ein anderer Server oder "
            f"ein Angriff. Wenn der Server neu installiert wurde: auf dem Docker-Host die Datei "
            f"{_host_path(known_hosts)} löschen und erneut „Verbindung testen“.") from None
    except paramiko.SSHException as exc:
        if "not found in known_hosts" in str(exc):
            raise RemoteError(f"Der Server-Schlüssel von {host} ist noch unbekannt. Bitte zuerst "
                              "beim Ziel „Verbindung testen“ ausführen.") from None
        if isinstance(exc, paramiko.AuthenticationException):
            raise RemoteError(f"Anmeldung als {username} an {host} abgelehnt. {auth_hint}".strip()) from None
        if "no acceptable" in str(exc).lower() or "incompatible" in str(exc).lower():
            raise RemoteError(f"SSH-Fehler bei {host}: Server und CertPilot haben keine gemeinsamen "
                              f"Verschlüsselungsverfahren ({exc}).") from None
        raise RemoteError(f"SSH-Fehler bei {host}: {exc}") from None
    except (socket.timeout, TimeoutError):
        raise RemoteError(f"{host}:{port} antwortet nicht (Zeitüberschreitung). Ist der Server vom Docker-Host "
                          f"aus erreichbar und Port {port} in der Firewall des Servers freigegeben?") from None
    except OSError as exc:
        raise RemoteError(f"Keine Verbindung zu {host}:{port}: {exc.strerror or exc}") from None
    fingerprint = client.get_transport().get_remote_server_key().fingerprint  # z. B. "SHA256:…"
    new_key = False
    if learn_host_key and not already_known:
        known_hosts.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        client.save_host_keys(str(known_hosts))
        known_hosts.chmod(0o600)
        new_key = True
    return client, fingerprint, new_key


def _host_path(path: Path) -> str:
    """Pfad im Container (/data/…) so, wie man ihn auf dem Docker-Host findet."""
    from certpilot.settings import get_settings

    try:
        return "/home/certpilot/data/" + str(path.relative_to(get_settings().data_dir))
    except ValueError:
        return str(path)
