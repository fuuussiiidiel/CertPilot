"""Lädt den ACME-Client lego herunter, prüft die Prüfsumme und installiert ihn.

Wird nur beim Bauen des Container-Images ausgeführt (siehe Dockerfile).
Absichtlich in Python statt mit curl/apt, damit das Image keine zusätzlichen
Pakete braucht.

Aufruf: python install_lego.py <Version> <Architektur> <SHA256> <Zielordner>
"""

import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

DOWNLOAD_URL = (
    "https://github.com/go-acme/lego/releases/download/"
    "v{version}/lego_v{version}_linux_{arch}.tar.gz"
)


def main(version: str, arch: str, expected_sha256: str, target_dir: str) -> None:
    url = DOWNLOAD_URL.format(version=version, arch=arch)
    print(f"Lade {url}")
    with urllib.request.urlopen(url, timeout=120) as response:
        data = response.read()

    actual_sha256 = hashlib.sha256(data).hexdigest()
    if actual_sha256 != expected_sha256:
        sys.exit(
            f"Prüfsumme stimmt nicht!\n  erwartet: {expected_sha256}\n  erhalten: {actual_sha256}"
        )

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        member = archive.getmember("lego")
        binary = archive.extractfile(member).read()

    target = Path(target_dir) / "lego"
    target.write_bytes(binary)
    target.chmod(0o755)
    print(f"lego {version} installiert nach {target}")


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])
