"""Modulinstanzen (DNS-Zugänge und Ziele)

Revision: 0002
Vorgänger: 0001
"""

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "module_instances",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("module_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_module_instances")),
        sa.UniqueConstraint("kind", "name", name="uq_module_instances_kind_name"),
    )
    op.create_index(op.f("ix_module_instances_kind"), "module_instances", ["kind"])


def downgrade() -> None:
    op.drop_index(op.f("ix_module_instances_kind"), table_name="module_instances")
    op.drop_table("module_instances")
