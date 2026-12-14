"""Prüft, dass die Migrationen genau das Schema der Modelle erzeugen."""

import os

import pytest
from alembic.autogenerate import compare_metadata
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine

from certpilot.db import migrate
from certpilot.db.base import Base


def _assert_schema_matches_models(engine):
    with engine.connect() as conn:
        context = MigrationContext.configure(conn, opts={"compare_type": True})
        diff = compare_metadata(context, Base.metadata)
    assert diff == [], f"Modelle und Migrationen weichen ab – neue Migration nötig: {diff}"


def test_migrationen_sqlite(engine):
    assert migrate.current_revision(engine) == migrate.head_revision()
    _assert_schema_matches_models(engine)


def test_migration_ist_wiederholbar(engine):
    # Zweiter Aufruf darf nichts kaputt machen (passiert bei jedem Container-Start).
    migrate.upgrade_to_head(engine)
    assert migrate.current_revision(engine) == migrate.head_revision()


@pytest.mark.skipif(
    not os.environ.get("CERTPILOT_TEST_DATABASE_URL"),
    reason="CERTPILOT_TEST_DATABASE_URL nicht gesetzt (leere PostgreSQL-Testdatenbank)",
)
def test_migrationen_postgresql():
    engine = create_engine(os.environ["CERTPILOT_TEST_DATABASE_URL"])
    migrate.upgrade_to_head(engine)
    assert migrate.current_revision(engine) == migrate.head_revision()
    _assert_schema_matches_models(engine)
