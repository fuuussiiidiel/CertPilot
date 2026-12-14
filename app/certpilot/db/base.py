"""Grundlagen für alle Datenbanktabellen."""

from datetime import datetime, timezone

from sqlalchemy import DateTime, MetaData
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.types import TypeDecorator

# Einheitliche Namen für Indizes und Constraints. Alembic braucht feste Namen,
# um sie in späteren Migrationen wiederzufinden.
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def utcnow() -> datetime:
    """Aktuelle Zeit in UTC. In der Datenbank wird immer UTC gespeichert."""
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """Zeitstempel, der immer mit Zeitzone (UTC) gespeichert und gelesen wird.

    Verhindert Verwechslungen zwischen Zeiten mit und ohne Zeitzone.
    Zeiten ohne Zeitzone werden beim Speichern abgelehnt.
    """

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("Zeitstempel ohne Zeitzone dürfen nicht gespeichert werden")
        return value.astimezone(timezone.utc)

    def process_result_value(self, value, dialect):
        if value is None:
            return None
        # Manche Datenbanken (z. B. SQLite in Tests) liefern Zeiten ohne Zeitzone.
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value
