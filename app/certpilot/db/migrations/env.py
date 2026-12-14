"""Alembic-Umgebung.

Wird von Alembic bei jeder Migration ausgeführt. Die Datenbankverbindung kommt
entweder von CertPilot selbst (db/migrate.py) oder aus den Einstellungen.
"""

from alembic import context

from certpilot.db import models  # noqa: F401  (registriert alle Tabellen)
from certpilot.db.base import Base

target_metadata = Base.metadata


def run_migrations(connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        # Nötig für SQLite (Tests), schadet bei PostgreSQL nicht.
        render_as_batch=connection.dialect.name == "sqlite",
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


connection = context.config.attributes.get("connection")
if connection is not None:
    run_migrations(connection)
else:
    from certpilot.db.session import get_engine

    with get_engine().begin() as conn:
        run_migrations(conn)
