"""E-Mail-Benachrichtigung: Übersteuerung je Zertifikat, Stand der gemeldeten Ereignisse

Revision: 0007
Vorgänger: 0006
"""

import sqlalchemy as sa
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("certificates") as batch:
        for name in ("notify_failure", "notify_success", "notify_expiry"):
            batch.add_column(sa.Column(name, sa.String(length=8), nullable=False, server_default="default"))
        batch.add_column(sa.Column("notify_recipients", sa.Text(), nullable=False, server_default=""))
        batch.add_column(sa.Column("notify_state", sa.JSON(), nullable=False, server_default="{}"))
    with op.batch_alter_table("assignments") as batch:
        batch.add_column(sa.Column("failure_notified_at", sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("assignments") as batch:
        batch.drop_column("failure_notified_at")
    with op.batch_alter_table("certificates") as batch:
        for name in ("notify_state", "notify_recipients", "notify_expiry", "notify_success", "notify_failure"):
            batch.drop_column(name)
