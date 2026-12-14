"""Gilt für alle Tests (tests/ und die Modultests in app/certpilot/modules/).

Setzt für jeden Test einen Hauptschlüssel und leere Ordner für data, certs, logs und backups, damit
nichts außerhalb des Testordners berührt wird.
"""

import pytest

from certpilot.core import login_limit
from certpilot.settings import get_settings


@pytest.fixture(autouse=True)
def _isolated_settings(tmp_path, monkeypatch):
    for name in ("data", "certs", "logs", "backups"):
        folder = tmp_path / f"certpilot-{name}"
        folder.mkdir(mode=0o700)
        monkeypatch.setenv(f"CERTPILOT_{name.upper()}_DIR", str(folder))
    monkeypatch.setenv("CERTPILOT_SECRET_KEY", "test-" + "s" * 60)
    get_settings.cache_clear()
    login_limit.reset()
    yield
    get_settings.cache_clear()
