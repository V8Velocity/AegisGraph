"""Phase 4 schema: third_parties, dependency_edges, and drift_events tables.

Revision ID: 0004_phase4_supply_chain_graph_drift
Revises: 0003_phase3_tech_and_cves
Create Date: 2026-12-16 11:35:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0004_phase4_graph_drift"
down_revision: Union[str, None] = "0003_phase3_tech_and_cves"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "third_parties",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("vendor_name", sa.String(length=255), nullable=False),
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("category", sa.String(length=64), nullable=False, server_default="Cloud/DNS"),
        sa.Column("tier", sa.String(length=32), nullable=False, server_default="3rd-Party"),
        sa.Column("risk_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("risk_factors_json", JSONType, nullable=False),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("org_id", "domain", name="uq_third_parties_org_domain"),
    )
    op.create_index("ix_third_parties_org_id", "third_parties", ["org_id"])
    op.create_index("ix_third_parties_vendor_name", "third_parties", ["vendor_name"])
    op.create_index("ix_third_parties_domain", "third_parties", ["domain"])
    op.create_index("ix_third_parties_category", "third_parties", ["category"])
    op.create_index("ix_third_parties_tier", "third_parties", ["tier"])
    op.create_index("ix_third_parties_risk_score", "third_parties", ["risk_score"])
    op.create_index("ix_third_parties_org_tier", "third_parties", ["org_id", "tier"])
    op.create_index("ix_third_parties_org_risk", "third_parties", ["org_id", "risk_score"])

    op.create_table(
        "dependency_edges",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("source_id", sa.String(length=64), nullable=False),
        sa.Column("target_type", sa.String(length=32), nullable=False),
        sa.Column("target_id", sa.String(length=64), nullable=False),
        sa.Column("relationship", sa.String(length=32), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False, server_default="1"),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "org_id",
            "source_type",
            "source_id",
            "target_type",
            "target_id",
            "relationship",
            name="uq_dep_edges_org_src_tgt_rel",
        ),
    )
    op.create_index("ix_dependency_edges_org_id", "dependency_edges", ["org_id"])
    op.create_index("ix_dependency_edges_relationship", "dependency_edges", ["relationship"])
    op.create_index("ix_dep_edges_org_rel", "dependency_edges", ["org_id", "relationship"])
    op.create_index("ix_dep_edges_source", "dependency_edges", ["source_type", "source_id"])
    op.create_index("ix_dep_edges_target", "dependency_edges", ["target_type", "target_id"])

    op.create_table(
        "drift_events",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "previous_scan_id",
            sa.String(length=36),
            sa.ForeignKey("scans.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "current_scan_id",
            sa.String(length=36),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event_type", sa.String(length=32), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="Medium"),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("before_json", JSONType, nullable=False),
        sa.Column("after_json", JSONType, nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_drift_events_org_id", "drift_events", ["org_id"])
    op.create_index("ix_drift_events_previous_scan_id", "drift_events", ["previous_scan_id"])
    op.create_index("ix_drift_events_current_scan_id", "drift_events", ["current_scan_id"])
    op.create_index("ix_drift_events_event_type", "drift_events", ["event_type"])
    op.create_index("ix_drift_events_severity", "drift_events", ["severity"])
    op.create_index("ix_drift_events_detected_at", "drift_events", ["detected_at"])
    op.create_index("ix_drift_org_detected", "drift_events", ["org_id", "detected_at"])
    op.create_index(
        "ix_drift_org_type_sev", "drift_events", ["org_id", "event_type", "severity"]
    )


def downgrade() -> None:
    op.drop_table("drift_events")
    op.drop_table("dependency_edges")
    op.drop_table("third_parties")
