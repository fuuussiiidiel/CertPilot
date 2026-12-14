"""Datenbank-Migrationen mit Alembic.

Beim Start des Containers wird das Schema automatisch auf den neuesten Stand
gebracht (siehe cli.py, Befehl "serve"). Die Migrationsskripte liegen unter
db/migrations/versions/.
"""

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Engine

MIGRATIONS_DIR = Path(__file__).parent / "migrations"


def alembic_config() -> Config:
    config = Config()
    config.set_main_option("script_location", str(MIGRATIONS_DIR))
    return config


def upgrade_to_head(engine: Engine) -> None:
    """Führt alle noch fehlenden Migrationen aus."""
    config = alembic_config()
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, "head")


def head_revision() -> str | None:
    """Neueste Schema-Version laut Migrationsskripten."""
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def current_revision(engine: Engine) -> str | None:
    """Schema-Version, auf der die Datenbank gerade steht."""
    with engine.connect() as connection:
        return MigrationContext.configure(connection).get_current_revision()
