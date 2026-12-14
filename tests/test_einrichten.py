"""Einrichtungsskript docker/einrichten.sh mit dem aktuellen Benutzer in einem Testordner."""

import getpass
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "docker" / "einrichten.sh"

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or shutil.which("bash") is None, reason="nur unter Linux mit bash"
)


def run(home: Path, *args: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "CERTPILOT_HOME": str(home), "CERTPILOT_USER": getpass.getuser(), "PATH": "/usr/bin:/bin"}
    return subprocess.run(["bash", str(SCRIPT), *args], env=env, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=60)


@pytest.fixture
def home(tmp_path):
    home = tmp_path / "certpilot"
    home.mkdir()
    (home / "app").symlink_to(ROOT)
    return home


def env_values(home: Path) -> dict[str, str]:
    lines = (home / ".env").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if line and not line.startswith("#"))


def test_syntax():
    assert subprocess.run(["bash", "-n", str(SCRIPT)]).returncode == 0


def test_einrichtung_legt_alles_an(home):
    result = run(home, "--ja", "--ohne-start")
    assert "[BEHOBEN] .env angelegt" in result.stdout, result.stdout
    for name, mode in [("postgres", 0o700), ("data", 0o700), ("certs", 0o700), ("backups", 0o700), ("logs", 0o750)]:
        assert stat.S_IMODE((home / name).stat().st_mode) == mode
    assert stat.S_IMODE((home / ".env").stat().st_mode) == 0o600
    assert os.readlink(home / "docker-compose.yml") == "app/docker-compose.yml"
    values = env_values(home)
    assert values["PUID"] == str(os.getuid()) and values["PGID"] == str(os.getgid())
    assert values["CERTPILOT_HOME"] == str(home)
    assert len(values["CERTPILOT_SECRET_KEY"]) == 64 and len(values["POSTGRES_PASSWORD"]) == 48
    assert values["CERTPILOT_SECRET_KEY"] in result.stdout  # wird zum Aufbewahren angezeigt


def test_pruefen_aendert_nichts(home):
    run(home, "--ja", "--ohne-start")
    (home / "certs").chmod(0o755)
    (home / "logs").rmdir()
    env = home / ".env"
    env.write_text(env.read_text().replace(f"PUID={os.getuid()}", "PUID=4711"))
    before = env.read_text()

    result = run(home, "--pruefen")
    assert result.returncode == 1
    assert "certs/: Rechte 755 zu offen" in result.stdout
    assert "logs/ fehlt" in result.stdout
    assert "PUID ist „4711“" in result.stdout
    assert env.read_text() == before
    assert not (home / "logs").exists()

    result = run(home, "--ja", "--ohne-start")
    assert "PUID von „4711“" in result.stdout
    assert stat.S_IMODE((home / "certs").stat().st_mode) == 0o700
    assert (home / "logs").is_dir()
    assert env_values(home)["PUID"] == str(os.getuid())


def test_geheimnisse_bleiben_bei_vorhandener_datenbank(home):
    run(home, "--ja", "--ohne-start")
    (home / "postgres" / "PG_VERSION").write_text("18\n")
    env = home / ".env"
    text = env.read_text()
    old_password = env_values(home)["POSTGRES_PASSWORD"]
    env.write_text(text.replace(f"CERTPILOT_SECRET_KEY={env_values(home)['CERTPILOT_SECRET_KEY']}",
                                "CERTPILOT_SECRET_KEY=BITTE_AENDERN"))

    result = run(home, "--ja", "--ohne-start")
    assert result.returncode == 1
    assert "CERTPILOT_SECRET_KEY nicht gesetzt, die Datenbank existiert aber schon" in result.stdout
    assert env_values(home)["CERTPILOT_SECRET_KEY"] == "BITTE_AENDERN"
    assert env_values(home)["POSTGRES_PASSWORD"] == old_password


def test_fehlende_eintraege_werden_ergaenzt(home):
    run(home, "--ja", "--ohne-start")
    env = home / ".env"
    env.write_text("\n".join(l for l in env.read_text().splitlines() if not l.startswith("CERTPILOT_SESSION_HOURS")))
    result = run(home, "--ja", "--ohne-start")
    assert "CERTPILOT_SESSION_HOURS=12 ergänzt" in result.stdout
    assert env_values(home)["CERTPILOT_SESSION_HOURS"] == "12"
