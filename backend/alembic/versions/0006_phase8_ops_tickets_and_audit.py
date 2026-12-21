"""Phase 8 schema: remediation_tickets and audit_logs tables.

Revision ID: 0006_phase8_ops_audit
Revises: 0005_phase7_threat_intel_oss
Create Date: 2026-12-22 00:40:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0006_phase8_ops_audit"
down_revision: Union[str, None] = "0005_phase7_threat_intel_oss"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "remediation_tickets",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("finding_type", sa.String(length=32), nullable=False),
        sa.Column("finding_id", sa.String(length=255), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="HIGH"),
        sa.Column("owner_team", sa.String(length=64), nullable=False, server_default="AppSec"),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="OPEN"),
        sa.Column("sla_due_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("external_ref", sa.String(length=64), nullable=False),
        sa.Column("notes", sa.Text(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_remediation_tickets_org_id", "remediation_tickets", ["org_id"])
    op.create_index("ix_remediation_tickets_finding_type", "remediation_tickets", ["finding_type"])
    op.create_index("ix_remediation_tickets_finding_id", "remediation_tickets", ["finding_id"])
    op.create_index("ix_remediation_tickets_severity", "remediation_tickets", ["severity"])
    op.create_index("ix_remediation_tickets_owner_team", "remediation_tickets", ["owner_team"])
    op.create_index("ix_remediation_tickets_status", "remediation_tickets", ["status"])
    op.create_index("ix_remediation_tickets_external_ref", "remediation_tickets", ["external_ref"])
    op.create_index(
        "ix_remediation_tickets_org_status", "remediation_tickets", ["org_id", "status"]
    )
    op.create_index(
        "ix_remediation_tickets_org_team", "remediation_tickets", ["org_id", "owner_team"]
    )

    op.create_table(
        "audit_logs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("actor_role", sa.String(length=32), nullable=False),
        sa.Column("action_type", sa.String(length=64), nullable=False),
        sa.Column("target", sa.String(length=512), nullable=False),
        sa.Column("details_json", JSONType, nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_audit_logs_org_id", "audit_logs", ["org_id"])
    op.create_index("ix_audit_logs_actor_role", "audit_logs", ["actor_role"])
    op.create_index("ix_audit_logs_action_type", "audit_logs", ["action_type"])
    op.create_index("ix_audit_logs_timestamp", "audit_logs", ["timestamp"])
    op.create_index("ix_audit_logs_org_ts", "audit_logs", ["org_id", "timestamp"])
    op.create_index("ix_audit_logs_action_ts", "audit_logs", ["action_type", "timestamp"])


def downgrade() -> None:
    op.drop_table("audit_logs")
    op.drop_table("remediation_tickets")
