"""Sitzungen merken sich den zweiten Faktor; Zähler für Wiederherstellungscodes

Revision: 0009
Vorgänger: 0008

login_sessions.second_factor: Die Sitzung entstand mit bestandenem zweitem
Faktor (oder direkt beim Einrichten der Zwei-Faktor-Anmeldung). Bestehende
Sitzungen bekommen False: Wer die Zwei-Faktor-Anmeldung nutzt, meldet sich
nach dem Update einmal neu an.

users.recovery_version: wird bei jeder Änderung der Wiederherstellungscodes
erhöht, damit ein Code auch bei gleichzeitigen Anfragen nur einmal gilt.
"""

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("login_sessions") as batch:
        batch.add_column(sa.Column("second_factor", sa.Boolean(), nullable=False, server_default=sa.false()))
    with op.batch_alter_table("users") as batch:
        batch.add_column(sa.Column("recovery_version", sa.Integer(), nullable=False, server_default="0"))


def downgrade() -> None:
    with op.batch_alter_table("users") as batch:
        batch.drop_column("recovery_version")
    with op.batch_alter_table("login_sessions") as batch:
        batch.drop_column("second_factor")
