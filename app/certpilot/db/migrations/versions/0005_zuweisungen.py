"""Zuweisungen und Verteilungsverlauf

Revision: 0005
Vorgänger: 0004
"""

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "assignments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("certificate_id", sa.Integer(), nullable=False),
        sa.Column("target_id", sa.Integer(), nullable=False),
        sa.Column("label", sa.String(length=100), nullable=False),
        sa.Column("config", sa.JSON(), nullable=False),
        sa.Column("auto_deploy", sa.Boolean(), nullable=False),
        sa.Column("deployed_version_id", sa.Integer(), nullable=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_success", sa.Boolean(), nullable=True),
        sa.Column("last_message", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(["certificate_id"], ["certificates.id"],
                                name=op.f("fk_assignments_certificate_id_certificates"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["target_id"], ["module_instances.id"],
                                name=op.f("fk_assignments_target_id_module_instances"), ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(["deployed_version_id"], ["certificate_versions.id"],
                                name=op.f("fk_assignments_deployed_version_id_certificate_versions"),
                                ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_assignments")),
    )
    op.create_index(op.f("ix_assignments_certificate_id"), "assignments", ["certificate_id"])
    op.create_index(op.f("ix_assignments_target_id"), "assignments", ["target_id"])
    op.create_table(
        "deployments",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("assignment_id", sa.Integer(), nullable=False),
        sa.Column("version_id", sa.Integer(), nullable=True),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("dry_run", sa.Boolean(), nullable=False),
        sa.Column("success", sa.Boolean(), nullable=False),
        sa.Column("rolled_back", sa.Boolean(), nullable=False),
        sa.Column("username", sa.String(length=64), nullable=True),
        sa.Column("reason", sa.String(length=200), nullable=False),
        sa.Column("message", sa.Text(), nullable=False),
        sa.Column("steps", sa.JSON(), nullable=False),
        sa.ForeignKeyConstraint(["assignment_id"], ["assignments.id"],
                                name=op.f("fk_deployments_assignment_id_assignments"), ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["version_id"], ["certificate_versions.id"],
                                name=op.f("fk_deployments_version_id_certificate_versions"), ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_deployments")),
    )
    op.create_index(op.f("ix_deployments_assignment_id"), "deployments", ["assignment_id"])


def downgrade() -> None:
    op.drop_index(op.f("ix_deployments_assignment_id"), table_name="deployments")
    op.drop_table("deployments")
    op.drop_index(op.f("ix_assignments_target_id"), table_name="assignments")
    op.drop_index(op.f("ix_assignments_certificate_id"), table_name="assignments")
    op.drop_table("assignments")
