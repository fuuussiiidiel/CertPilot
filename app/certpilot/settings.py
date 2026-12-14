"""Einstellungen der Anwendung.

Alle Werte kommen aus Umgebungsvariablen (im Container gesetzt über
docker-compose aus /home/certpilot/.env). Im Code stehen nur neutrale
Standardwerte, nichts Umgebungsspezifisches wie Domains oder Zugangsdaten.
"""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import URL


class Settings(BaseSettings):
    model_config = SettingsConfigDict(extra="ignore")

    # --- Datenbank ---
    postgres_host: str = "localhost"
    postgres_port: int = 5432
    postgres_db: str = "certpilot"
    postgres_user: str = "certpilot"
    # SecretStr verhindert, dass das Passwort versehentlich in Logs landet.
    postgres_password: SecretStr = SecretStr("")

    # --- Verschlüsselung ---
    # Hauptschlüssel für die Verschlüsselung von Zugangsdaten in der Datenbank.
    secret_key: SecretStr = Field(
        default=SecretStr(""), validation_alias="CERTPILOT_SECRET_KEY"
    )

    # --- Ordner im Container (Bind-Mounts aus /home/certpilot) ---
    data_dir: Path = Field(default=Path("/data"), validation_alias="CERTPILOT_DATA_DIR")
    certs_dir: Path = Field(default=Path("/certs"), validation_alias="CERTPILOT_CERTS_DIR")
    logs_dir: Path = Field(default=Path("/logs"), validation_alias="CERTPILOT_LOGS_DIR")
    backups_dir: Path = Field(default=Path("/backups"), validation_alias="CERTPILOT_BACKUPS_DIR")

    # --- Weboberfläche ---
    # Wie lange eine Anmeldung gültig bleibt (Stunden).
    session_hours: int = Field(default=12, validation_alias="CERTPILOT_SESSION_HOURS")
    # Namen und IP-Adressen, unter denen die Oberfläche aufgerufen wird (kommagetrennt).
    # Landen im selbstsignierten HTTPS-Zertifikat. localhost und 127.0.0.1 sind immer dabei.
    ui_hostnames: str = Field(default="", validation_alias="CERTPILOT_UI_HOSTNAMES")

    # --- Externe Werkzeuge ---
    lego_binary: str = Field(default="lego", validation_alias="CERTPILOT_LEGO_BINARY")

    @property
    def ui_tls_dir(self) -> Path:
        """Ablage des HTTPS-Zertifikats der Oberfläche."""
        return self.data_dir / "tls"

    @property
    def database_url(self) -> URL:
        """Verbindungs-URL für SQLAlchemy (Treiber: psycopg 3)."""
        return URL.create(
            drivername="postgresql+psycopg",
            username=self.postgres_user,
            password=self.postgres_password.get_secret_value(),
            host=self.postgres_host,
            port=self.postgres_port,
            database=self.postgres_db,
        )


@lru_cache
def get_settings() -> Settings:
    """Liefert die Einstellungen (einmal gelesen, danach zwischengespeichert)."""
    return Settings()
