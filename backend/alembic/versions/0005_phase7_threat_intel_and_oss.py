"""Phase 7 schema: threat_intel_leads and oss_components tables.

Revision ID: 0005_phase7_threat_intel_oss
Revises: 0004_phase4_graph_drift
Create Date: 2026-12-22 00:20:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0005_phase7_threat_intel_oss"
down_revision: Union[str, None] = "0004_phase4_graph_drift"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "threat_intel_leads",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column(
            "vendor_id",
            sa.String(length=36),
            sa.ForeignKey("third_parties.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("category", sa.String(length=48), nullable=False),
        sa.Column("indicator_value", sa.String(length=512), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False, server_default="MEDIUM"),
        sa.Column(
            "verification_status",
            sa.String(length=32),
            nullable=False,
            server_default="UNCORROBORATED_LEAD",
        ),
        sa.Column("source_name", sa.String(length=255), nullable=False),
        sa.Column("source_reliability", sa.String(length=16), nullable=False, server_default="Medium"),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False, server_default="0.5"),
        sa.Column("safe_excerpt", sa.Text(), nullable=False, server_default=""),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("recommended_action", sa.Text(), nullable=False, server_default=""),
        sa.Column("analyst_rationale", sa.Text(), nullable=True),
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "org_id",
            "category",
            "indicator_value",
            "source_name",
            name="uq_threat_intel_org_cat_ind_src",
        ),
    )
    op.create_index("ix_threat_intel_leads_org_id", "threat_intel_leads", ["org_id"])
    op.create_index("ix_threat_intel_leads_asset_id", "threat_intel_leads", ["asset_id"])
    op.create_index("ix_threat_intel_leads_vendor_id", "threat_intel_leads", ["vendor_id"])
    op.create_index("ix_threat_intel_leads_category", "threat_intel_leads", ["category"])
    op.create_index("ix_threat_intel_leads_indicator_value", "threat_intel_leads", ["indicator_value"])
    op.create_index("ix_threat_intel_leads_severity", "threat_intel_leads", ["severity"])
    op.create_index(
        "ix_threat_intel_leads_verification_status", "threat_intel_leads", ["verification_status"]
    )
    op.create_index("ix_threat_intel_leads_observed_at", "threat_intel_leads", ["observed_at"])
    op.create_index(
        "ix_threat_intel_org_cat_status",
        "threat_intel_leads",
        ["org_id", "category", "verification_status"],
    )
    op.create_index("ix_threat_intel_org_sev", "threat_intel_leads", ["org_id", "severity"])

    op.create_table(
        "oss_components",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("package_name", sa.String(length=255), nullable=False),
        sa.Column("version", sa.String(length=64), nullable=True),
        sa.Column("ecosystem", sa.String(length=32), nullable=False, server_default="cdn-js"),
        sa.Column("license_type", sa.String(length=64), nullable=False, server_default="Unknown"),
        sa.Column("license_risk", sa.String(length=16), nullable=False, server_default="Low"),
        sa.Column("is_outdated", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_malicious_flagged", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("linked_cves_json", JSONType, nullable=False),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "org_id",
            "asset_id",
            "package_name",
            "ecosystem",
            name="uq_oss_comp_org_asset_pkg_eco",
        ),
    )
    op.create_index("ix_oss_components_org_id", "oss_components", ["org_id"])
    op.create_index("ix_oss_components_asset_id", "oss_components", ["asset_id"])
    op.create_index("ix_oss_components_package_name", "oss_components", ["package_name"])
    op.create_index("ix_oss_components_ecosystem", "oss_components", ["ecosystem"])
    op.create_index("ix_oss_components_license_risk", "oss_components", ["license_risk"])
    op.create_index("ix_oss_components_is_outdated", "oss_components", ["is_outdated"])
    op.create_index(
        "ix_oss_components_is_malicious_flagged", "oss_components", ["is_malicious_flagged"]
    )
    op.create_index("ix_oss_comp_org_risk", "oss_components", ["org_id", "license_risk"])
    op.create_index("ix_oss_comp_org_outdated", "oss_components", ["org_id", "is_outdated"])


def downgrade() -> None:
    op.drop_table("oss_components")
    op.drop_table("threat_intel_leads")
