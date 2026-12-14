"""Verbindung zur Datenbank.

Eine einzige Engine pro Prozess; sie verwaltet einen Verbindungspool.
"""

from collections.abc import Iterator
from functools import lru_cache

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker

from certpilot.settings import get_settings


@lru_cache
def get_engine() -> Engine:
    settings = get_settings()
    return create_engine(
        settings.database_url,
        # Prüft Verbindungen vor der Benutzung, z. B. nach einem DB-Neustart.
        pool_pre_ping=True,
        # Nicht ewig warten, wenn die Datenbank nicht erreichbar ist.
        connect_args={"connect_timeout": 3},
    )


@lru_cache
def get_sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(bind=get_engine(), expire_on_commit=False)


def get_db() -> Iterator[Session]:
    """FastAPI-Abhängigkeit: eine Datenbanksitzung pro Anfrage."""
    with get_sessionmaker()() as db:
        yield db
