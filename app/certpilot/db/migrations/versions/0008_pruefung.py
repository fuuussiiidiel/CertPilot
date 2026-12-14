"""Regelmäßige Prüfung der Zuweisungen

Revision: 0008
Vorgänger: 0007
"""

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("assignments") as batch:
        batch.add_column(sa.Column("check_at", sa.DateTime(timezone=True), nullable=True))
        batch.add_column(sa.Column("check_ok", sa.Boolean(), nullable=True))
        batch.add_column(sa.Column("check_message", sa.Text(), nullable=True))
        batch.add_column(sa.Column("check_steps", sa.JSON(), nullable=False, server_default="[]"))
        batch.add_column(sa.Column("check_notified_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("assignments") as batch:
        for name in ("check_notified_at", "check_steps", "check_message", "check_ok", "check_at"):
            batch.drop_column(name)
