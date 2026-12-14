"""Zertifikate bei Let's Encrypt (oder einem anderen ACME-Server) über lego holen.

CertPilot implementiert das ACME-Protokoll nicht selbst, sondern ruft das
bewährte Werkzeug lego auf (https://go-acme.github.io/lego/). Die
Zugangsdaten des DNS-Anbieters bekommt lego als Umgebungsvariablen vom
DNS-Modul, siehe modules/base.py (DnsModule.lego_environment).

Ablage von lego unter data/lego/:
  accounts/          ACME-Konten (je Server und E-Mail-Adresse), werden geteilt
  zertifikate/<id>/  Arbeitsordner je Zertifikat; „accounts“ darin ist ein
                     Verweis auf den gemeinsamen Ordner
"""

import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from certpilot.core.bundle import CertificateBundle
from certpilot.core.certificates import CertificateError, build_bundle

# Höchstdauer eines lego-Laufs. DNS-Änderungen brauchen bei manchen Anbietern
# einige Minuten, bis sie überall sichtbar sind.
LEGO_TIMEOUT_SECONDS = 20 * 60
# So viele Zeichen der lego-Ausgabe werden bei Fehlern angezeigt.
LOG_TAIL_CHARS = 3000

# Umgebungsvariablen des Containers, die lego bekommen darf. Alles andere
# (z. B. CERTPILOT_SECRET_KEY, POSTGRES_PASSWORD) bleibt lego verborgen.
PASSTHROUGH_ENV = (
    "PATH", "TZ", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy",
    "SSL_CERT_FILE", "SSL_CERT_DIR",
    # Eigene Stammzertifikate für einen internen ACME-Server
    "LEGO_CA_CERTIFICATES",
)


@dataclass
class AcmeRequest:
    domains: list[str]
    email: str
    server_url: str
    key_type: str
    dns_provider: str  # lego-Name, z. B. "ovh"
    dns_environment: dict[str, str] = field(repr=False)  # Zugangsdaten: nie protokollieren!
    dns_resolvers: list[str] = field(default_factory=list)  # leer = DNS-Server des Systems


class AcmeError(CertificateError):
    """lego ist fehlgeschlagen. log enthält das Ende der Ausgabe."""

    def __init__(self, message: str, log: str = ""):
        super().__init__(message)
        self.log = log


def build_command(lego_binary: str, request: AcmeRequest, path: Path) -> list[str]:
    command = [
        lego_binary,
        "--accept-tos",
        "--email", request.email,
        "--server", request.server_url,
        "--path", str(path),
        "--key-type", request.key_type,
        "--dns", request.dns_provider,
    ]
    for resolver in request.dns_resolvers:
        command += ["--dns.resolvers", resolver]
    for domain in request.domains:
        command += ["--domains", domain]
    command.append("run")
    return command


def build_environment(request: AcmeRequest) -> dict[str, str]:
    env = {name: os.environ[name] for name in PASSTHROUGH_ENV if name in os.environ}
    env.update(request.dns_environment)
    return env


def prepare_workdir(lego_root: Path, certificate_id: int) -> Path:
    """Arbeitsordner anlegen und alte Ergebnisse entfernen."""
    accounts = lego_root / "accounts"
    workdir = lego_root / "zertifikate" / str(certificate_id)
    # Jede Ebene einzeln anlegen, damit alle nur für den Eigentümer zugänglich sind.
    for folder in (lego_root, accounts, workdir.parent, workdir):
        folder.mkdir(exist_ok=True, mode=0o700)
    link = workdir / "accounts"
    if not link.is_symlink():
        if link.exists():
            raise CertificateError(f"{link} ist ein Ordner statt eines Verweises; bitte entfernen.")
        os.symlink(os.path.relpath(accounts, workdir), link)
    results = workdir / "certificates"
    if results.is_dir():
        for old in results.iterdir():
            old.unlink()
    return workdir


def read_result(workdir: Path) -> CertificateBundle:
    """Liest das von lego geschriebene Zertifikat.

    lego legt in certificates/ ab: <name>.crt (Zertifikat + Zwischenzertifikat),
    <name>.issuer.crt, <name>.key und <name>.json. <name> ist die erste Domain,
    bei Wildcards mit „_“ statt „*“.
    """
    results = workdir / "certificates"
    crts = sorted(p for p in results.glob("*.crt") if not p.name.endswith(".issuer.crt")) if results.is_dir() else []
    if len(crts) != 1:
        raise CertificateError(f"lego hat kein eindeutiges Ergebnis in {results} hinterlassen.")
    crt = crts[0]
    key_file = crt.with_suffix(".key")
    issuer_file = crt.with_name(crt.stem + ".issuer.crt")
    certs = x509.load_pem_x509_certificates(crt.read_bytes())
    if len(certs) == 1 and issuer_file.exists():
        certs += x509.load_pem_x509_certificates(issuer_file.read_bytes())
    key = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
    return build_bundle(key, certs)


def open_log(log_dir: Path, name: str, command: list[str]):
    """Legt die Logdatei an und schreibt den Kopf. lego schreibt während des Laufs hinein."""
    log_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = datetime.now().astimezone().strftime("%Y%m%d-%H%M%S")  # Ortszeit (TZ)
    path = log_dir / f"{name}-{stamp}.log"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    handle = os.fdopen(fd, "w", encoding="utf-8")
    handle.write("Befehl: " + " ".join(command) + "\n\n")
    handle.flush()
    return path, handle


def read_output(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="replace")
    return text.split("\n\n", 1)[1] if "\n\n" in text else ""


def explain(output: str) -> str:
    """Zusätzlicher Hinweis zu bekannten Fehlerbildern von lego."""
    if "propagation" in output and "time limit exceeded" in output:
        return ("Der TXT-Eintrag wurde angelegt, war aber bis zum Zeitlimit auf den zuständigen Nameservern "
                "nicht zu sehen. Häufige Ursache: Das interne DNS (z. B. Active Directory) führt dieselbe "
                "Domain (Split-DNS), oder DNS nach außen (Port 53) ist gesperrt. Abhilfe: unter Einstellungen "
                "„DNS-Server für die Prüfung“ öffentliche DNS-Server eintragen, z. B. 1.1.1.1, 9.9.9.9. ")
    return ""


def issue(request: AcmeRequest, *, lego_binary: str, lego_root: Path, log_dir: Path,
          certificate_id: int, log_name: str) -> CertificateBundle:
    """Führt lego aus und gibt das neue Zertifikat zurück. Wirft AcmeError bei Fehlern.

    Die Ausgabe von lego landet schon während des Laufs in logs/lego/, so
    lässt sich der Fortschritt mit tail -f verfolgen.
    """
    workdir = prepare_workdir(lego_root, certificate_id)
    command = build_command(lego_binary, request, workdir)
    log_path, handle = open_log(log_dir, log_name, command)
    where = f"logs/{log_path.parent.name}/{log_path.name}"
    with handle:
        try:
            proc = subprocess.Popen(command, env=build_environment(request), cwd=workdir,
                                    stdout=handle, stderr=subprocess.STDOUT, text=True)
        except FileNotFoundError:
            handle.write("lego nicht gefunden\n")
            raise AcmeError(f"lego wurde nicht gefunden ({lego_binary}).") from None
        try:
            returncode = proc.wait(timeout=LEGO_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            returncode = None
        handle.flush()
        handle.write(f"\nRückgabewert: {returncode}\n")
    output = read_output(log_path)
    if returncode is None:
        raise AcmeError(f"lego hat nach {LEGO_TIMEOUT_SECONDS // 60} Minuten nicht geantwortet. "
                        f"{explain(output)}Vollständige Ausgabe: {where}", output[-LOG_TAIL_CHARS:])
    if returncode != 0:
        raise AcmeError(f"lego ist fehlgeschlagen (Rückgabewert {returncode}). {explain(output)}"
                        f"Vollständige Ausgabe: {where}", output[-LOG_TAIL_CHARS:])
    return read_result(workdir)
