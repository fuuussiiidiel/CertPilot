"""Zugriff auf die Web-API von Synology DSM (ab DSM 7) über HTTPS.

Nur Standardbibliothek. Die NAS liefert meist ein selbst signiertes
Zertifikat oder eines für einen DNS-Namen aus, über den CertPilot sie nicht
anspricht. Deshalb gilt die Verbindung als vertrauenswürdig, wenn
  - das Zertifikat der NAS regulär gültig ist (Kette und Name), oder
  - sein SHA-256-Fingerprint bekannt ist (beim ersten Verbindungstest
    gespeichert, wie bei SSH, oder von CertPilot selbst verteilt).
Alles andere lehnt der Client ab, bevor Benutzer und Passwort gesendet werden.

Verwendete Aufrufe (alle über /webapi/entry.cgi):
  SYNO.API.Auth                    login / logout (Version 7)
  SYNO.Core.Certificate.CRT        list / delete / set
  SYNO.Core.Certificate            import (multipart)
  SYNO.Core.Certificate.Service    set (Dienste einem Zertifikat zuordnen)
"""

import hashlib
import http.client
import json
import secrets
import socket
import ssl
import time
import urllib.parse
from typing import Protocol

from certpilot.core.totp import PERIOD, TotpError, totp

TIMEOUT = 60

# Fehlercodes beim Anmelden (SYNO.API.Auth)
LOGIN_ERRORS = {
    400: "Benutzername oder Passwort falsch.",
    401: "Das Benutzerkonto ist deaktiviert.",
    402: "Der Benutzer hat keine Berechtigung (Mitglied der Gruppe „administrators“?).",
    403: "Die Anmeldung verlangt einen Code der Zwei-Faktor-Authentifizierung. Das TOTP-Geheimnis eintragen oder "
         "für den Benutzer die Zwei-Faktor-Authentifizierung abschalten.",
    404: "Der Code der Zwei-Faktor-Authentifizierung wurde abgelehnt (TOTP-Geheimnis und Uhrzeit prüfen).",
    406: "Für diesen Benutzer ist die Zwei-Faktor-Authentifizierung vorgeschrieben, aber nicht eingerichtet.",
    407: "Die IP-Adresse von CertPilot ist auf der NAS gesperrt (Systemsteuerung → Sicherheit → Schutz → "
         "Zulassen/Blockieren-Liste).",
    408: "Das Passwort ist abgelaufen und muss im Browser geändert werden.",
    409: "Das Passwort ist abgelaufen und muss im Browser geändert werden.",
    410: "Das Passwort muss beim nächsten Anmelden im Browser geändert werden.",
}
# Allgemeine Fehlercodes
COMMON_ERRORS = {
    101: "Parameter fehlt.",
    102: "Die NAS kennt diese Schnittstelle nicht (DSM-Version?).",
    103: "Die NAS kennt diese Methode nicht (DSM-Version?).",
    104: "Diese Version der Schnittstelle gibt es auf der NAS nicht (DSM-Version?).",
    105: "Keine Berechtigung. Der Benutzer muss Mitglied der Gruppe „administrators“ sein.",
    106: "Sitzung abgelaufen.",
    107: "Sitzung durch eine doppelte Anmeldung beendet.",
    119: "Sitzung ungültig.",
}


# Die NAS hat die Sitzung verworfen. DSM tut das gelegentlich auch mit einer gerade vergebenen Sitzung;
# CertPilot meldet sich dann einmal neu an und wiederholt die Anfrage.
SESSION_ERRORS = {106, 107, 119}


class DsmError(Exception):
    """Fehler beim Zugriff auf die NAS, mit verständlicher Meldung. code: Fehlercode der NAS, falls bekannt."""

    def __init__(self, message: str, code: int | None = None):
        super().__init__(message)
        self.code = code


class DsmConnection(Protocol):
    """Was das Modul von der Verbindung braucht (in Tests durch einen Nachbau ersetzt)."""

    served_fingerprint: str
    trust: str  # wie das Zertifikat der NAS geprüft wurde

    def list_certs(self) -> list[dict]: ...
    def import_cert(self, key_pem: str, cert_pem: str, chain_pem: str, desc: str, as_default: bool) -> str: ...
    def set_services(self, moves: list[dict]) -> dict: ...
    def delete_certs(self, ids: list[str]) -> None: ...
    def set_default(self, cert_id: str, desc: str) -> None: ...
    def close(self) -> None: ...
    def __enter__(self): ...
    def __exit__(self, *exc): ...


def encode_multipart(fields: dict[str, str], files: dict[str, tuple[str, bytes]]) -> tuple[bytes, str]:
    """Formular mit Datei-Anhängen (multipart/form-data). Gibt Inhalt und Content-Type zurück."""
    boundary = "----CertPilot" + secrets.token_hex(12)
    parts: list[bytes] = []
    for name, value in fields.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"\r\n\r\n'.encode()
                     + value.encode() + b"\r\n")
    for name, (filename, data) in files.items():
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="{name}"; filename="{filename}"\r\n'
                     f"Content-Type: application/x-x509-ca-cert\r\n\r\n".encode() + data + b"\r\n")
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _error_text(code, errors: dict[int, str]) -> str:
    try:
        known = errors.get(int(code)) or COMMON_ERRORS.get(int(code))
    except (TypeError, ValueError):
        known = None
    return f"{known} (Fehlercode {code})" if known else f"Fehlercode {code}"


class DsmClient:
    """Eine angemeldete Sitzung auf der NAS. Als Kontextmanager verwenden (meldet sich wieder ab)."""

    def __init__(self, host: str, port: int, username: str, password: str, *, trusted: set[str],
                 learn: bool = False, otp_secret: str = "", fingerprint_file: str = "", timeout: int = TIMEOUT):
        self.host, self.port, self.timeout = host, port, timeout
        self._trusted = {f.upper() for f in trusted}
        self._learn = learn
        self._fingerprint_file = fingerprint_file or "mit den gespeicherten Fingerprints"
        self.served_fingerprint = ""
        self.trust = ""
        self.new_fingerprint = False  # True: Fingerprint beim Verbindungstest neu übernommen
        self._sid = ""
        self._token = ""
        self._credentials = (username, password, otp_secret)
        self._otp_step = -1  # Zeitschritt des zuletzt benutzten TOTP-Codes (DSM nimmt einen Code nur einmal)
        self._login(username, password, otp_secret)

    # --- Transport ---

    def _connect(self) -> http.client.HTTPSConnection:
        """Baut die TLS-Verbindung auf und prüft das Zertifikat der NAS (siehe Moduldoku oben)."""
        verified = ssl.create_default_context()
        try:
            conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=verified)
            conn.connect()
            self._remember(conn, "gültiges Zertifikat")
            return conn
        except ssl.SSLCertVerificationError:
            pass
        except (OSError, http.client.HTTPException) as exc:
            if not isinstance(exc, ssl.SSLError):
                raise DsmError(self._network_error(exc)) from None
        unverified = ssl.create_default_context()
        unverified.check_hostname = False
        unverified.verify_mode = ssl.CERT_NONE
        try:
            conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=unverified)
            conn.connect()
        except (OSError, http.client.HTTPException) as exc:
            raise DsmError(self._network_error(exc)) from None
        fingerprint = self._fingerprint(conn)
        if fingerprint in self._trusted:
            self._remember(conn, "bekannter Fingerprint")
            return conn
        if self._learn and not self._trusted:
            self._trusted.add(fingerprint)
            self.new_fingerprint = True
            self._remember(conn, "Fingerprint neu gespeichert")
            return conn
        conn.close()
        if not self._trusted:
            raise DsmError(f"Das Zertifikat von {self.host}:{self.port} ist noch unbekannt. Bitte zuerst beim Ziel "
                           f"„Verbindung testen“ ausführen.")
        raise DsmError(f"Das Zertifikat von {self.host}:{self.port} hat sich geändert (SHA-256 {fingerprint}) und ist "
                       f"weder gültig noch von CertPilot verteilt. Möglicherweise ein anderes Gerät oder ein Angriff. "
                       f"Wurde das Zertifikat absichtlich außerhalb von CertPilot getauscht: auf dem Docker-Host "
                       f"die Datei {self._fingerprint_file} löschen und erneut „Verbindung testen“.")

    @staticmethod
    def _fingerprint(conn: http.client.HTTPSConnection) -> str:
        der = conn.sock.getpeercert(binary_form=True)
        return hashlib.sha256(der).hexdigest().upper()

    def _remember(self, conn: http.client.HTTPSConnection, trust: str) -> None:
        self.served_fingerprint = self._fingerprint(conn)
        self.trust = trust

    def _network_error(self, exc: Exception) -> str:
        if isinstance(exc, socket.gaierror):
            return f"Der Name {self.host} lässt sich nicht auflösen. Am einfachsten die IP-Adresse der NAS eintragen."
        if isinstance(exc, (TimeoutError, socket.timeout)):
            return f"Keine Antwort von {self.host}:{self.port} (Zeitüberschreitung). Firewall und Port prüfen."
        if isinstance(exc, ConnectionRefusedError):
            return (f"{self.host}:{self.port} lehnt die Verbindung ab. Ist der HTTPS-Port richtig (Standard 5001)? "
                    f"Systemsteuerung → Anmeldeportal → DSM.")
        if isinstance(exc, ssl.SSLError):
            return f"TLS-Verbindung zu {self.host}:{self.port} fehlgeschlagen: {exc}"
        return f"Keine Verbindung zu {self.host}:{self.port}: {exc}"

    def _send(self, method: str, query: dict, body: bytes | None = None, content_type: str = "") -> dict:
        path = "/webapi/entry.cgi?" + urllib.parse.urlencode(query)
        headers = {"Accept": "application/json"}
        if content_type:
            headers["Content-Type"] = content_type
        if self._token:
            headers["X-SYNO-TOKEN"] = self._token
        conn = self._connect()
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            status, raw = response.status, response.read()
        except (OSError, http.client.HTTPException) as exc:
            raise DsmError(self._network_error(exc)) from None
        finally:
            conn.close()
        if status != 200:
            raise DsmError(f"Die NAS antwortet mit HTTP {status}. Ist {self.host}:{self.port} die DSM-Oberfläche?")
        try:
            answer = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            raise DsmError("Die NAS liefert keine gültige Antwort (kein JSON). Ist das die DSM-Oberfläche?") from None
        if not isinstance(answer, dict):
            raise DsmError(f"Unerwartete Antwort der NAS: {answer!r}"[:300])
        return answer

    def call(self, api: str, method: str, version: int, params: dict | None = None,
             errors: dict[int, str] | None = None) -> dict:
        """Ruft eine API-Methode auf (Formular per POST) und gibt „data“ zurück."""

        def once() -> dict:
            fields = {"api": api, "method": method, "version": str(version)}
            for key, value in (params or {}).items():
                fields[key] = value if isinstance(value, str) else json.dumps(value)
            if self._sid:
                fields["_sid"] = self._sid
            answer = self._send("POST", {}, urllib.parse.urlencode(fields).encode(),
                                "application/x-www-form-urlencoded")
            return self._data(answer, f"{api} {method}", errors or {})

        if api == "SYNO.API.Auth":
            return once()
        return self._with_session(once)

    def _with_session(self, request):
        """Führt die Anfrage aus. Verwirft die NAS die Sitzung, einmal neu anmelden und wiederholen.

        Bei diesen Fehlern hat die NAS die Anfrage gar nicht ausgeführt, die
        Wiederholung ist also auch für Import oder Dienstwechsel sicher.
        """
        try:
            return request()
        except DsmError as exc:
            if exc.code not in SESSION_ERRORS or not self._sid:
                raise
        self._sid = self._token = ""
        self._login(*self._credentials)
        return request()

    @staticmethod
    def _data(answer: dict, what: str, errors: dict[int, str]) -> dict:
        if not answer.get("success"):
            code = (answer.get("error") or {}).get("code", "?")
            try:
                number = int(code)
            except (TypeError, ValueError):
                number = None
            raise DsmError(f"{what}: {_error_text(code, errors)}", number)
        data = answer.get("data")
        return data if isinstance(data, dict) else {}

    # --- Sitzung ---

    def _login(self, username: str, password: str, otp_secret: str) -> None:
        params = {"account": username, "passwd": password, "session": "CertPilot", "format": "sid",
                  "enable_syno_token": "yes"}
        if otp_secret:
            # Ein Code gilt bei DSM nur einmal: bei erneuter Anmeldung auf den nächsten warten.
            while int(time.time() // PERIOD) <= self._otp_step:
                time.sleep(1)
            now = time.time()
            self._otp_step = int(now // PERIOD)
            try:
                params["otp_code"] = totp(otp_secret, at=now)
            except TotpError as exc:
                raise DsmError(str(exc)) from None
        data = self.call("SYNO.API.Auth", "login", 7, params, LOGIN_ERRORS)
        self._sid = str(data.get("sid", ""))
        self._token = str(data.get("synotoken", ""))
        if not self._sid:
            raise DsmError("Anmeldung an der NAS fehlgeschlagen: keine Sitzung erhalten.")

    def close(self) -> None:
        if not self._sid:
            return
        try:
            self.call("SYNO.API.Auth", "logout", 7, {"session": "CertPilot"})
        except DsmError:
            pass  # Abmelden ist nur Aufräumen
        self._sid = self._token = ""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    # --- Zertifikate ---

    def list_certs(self) -> list[dict]:
        data = self.call("SYNO.Core.Certificate.CRT", "list", 1)
        certs = data.get("certificates")
        return [c for c in certs if isinstance(c, dict)] if isinstance(certs, list) else []

    def import_cert(self, key_pem: str, cert_pem: str, chain_pem: str, desc: str, as_default: bool) -> str:
        """Importiert als neues Zertifikat und gibt dessen ID zurück."""
        fields = {"id": "", "desc": desc}
        if as_default:
            fields["as_default"] = "true"
        files = {"key": ("privkey.pem", key_pem.encode()), "cert": ("cert.pem", cert_pem.encode())}
        if chain_pem.strip():
            files["inter_cert"] = ("chain.pem", chain_pem.encode())
        body, content_type = encode_multipart(fields, files)

        def once() -> dict:
            query = {"api": "SYNO.Core.Certificate", "method": "import", "version": "1", "SynoToken": self._token,
                     "_sid": self._sid}
            return self._data(self._send("POST", query, body, content_type), "Zertifikat importieren", {})

        data = self._with_session(once)
        cert_id = str(data.get("id", ""))
        if not cert_id:
            raise DsmError(f"Unerwartete Antwort auf den Import: {data!r}"[:300])
        return cert_id

    def set_services(self, moves: list[dict]) -> dict:
        """moves: [{"service": <Dienst wie in der Liste>, "old_id": "…", "id": "…"}]"""
        return self.call("SYNO.Core.Certificate.Service", "set", 1, {"settings": moves})

    def delete_certs(self, ids: list[str]) -> None:
        self.call("SYNO.Core.Certificate.CRT", "delete", 1, {"ids": ids})

    def set_default(self, cert_id: str, desc: str) -> None:
        """Ein vorhandenes Zertifikat zum Standardzertifikat machen (wie „Bearbeiten“ in DSM)."""
        self.call("SYNO.Core.Certificate.CRT", "set", 1, {"id": cert_id, "desc": desc, "as_default": True})
