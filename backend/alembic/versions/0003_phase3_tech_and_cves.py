"""Phase 3 schema: technologies and vulnerabilities tables with AI Judge verdicts.

Revision ID: 0003_phase3_tech_and_cves
Revises: 0002_phase2_env_and_apis
Create Date: 2026-12-15 18:05:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0003_phase3_tech_and_cves"
down_revision: Union[str, None] = "0002_phase2_env_and_apis"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "technologies",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("category", sa.String(length=32), nullable=False, server_default="Web Server"),
        sa.Column("product_name", sa.String(length=128), nullable=False),
        sa.Column("raw_version", sa.String(length=128), nullable=True),
        sa.Column("normalized_cpe", sa.String(length=255), nullable=True),
        sa.Column("confidence_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("previous_version", sa.String(length=128), nullable=True),
        sa.Column("version_changed", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "asset_id",
            "category",
            "product_name",
            name="uq_technologies_asset_cat_product",
        ),
    )
    op.create_index("ix_technologies_asset_id", "technologies", ["asset_id"])
    op.create_index("ix_technologies_category", "technologies", ["category"])
    op.create_index("ix_technologies_product_name", "technologies", ["product_name"])
    op.create_index("ix_technologies_normalized_cpe", "technologies", ["normalized_cpe"])
    op.create_index("ix_technologies_version_changed", "technologies", ["version_changed"])
    op.create_index(
        "ix_technologies_asset_changed",
        "technologies",
        ["asset_id", "version_changed"],
    )

    op.create_table(
        "vulnerabilities",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "technology_id",
            sa.String(length=36),
            sa.ForeignKey("technologies.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_severity", sa.String(length=16), nullable=True),
        sa.Column("epss_score", sa.Float(), nullable=True),
        sa.Column("epss_percentile", sa.Float(), nullable=True),
        sa.Column("is_cisa_kev", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("raw_description", sa.Text(), nullable=False, server_default=""),
        sa.Column(
            "ai_verdict",
            sa.String(length=32),
            nullable=False,
            server_default="Needs Manual Review",
        ),
        sa.Column("ai_confidence", sa.Float(), nullable=False, server_default="0"),
        sa.Column("ai_reasoning", sa.Text(), nullable=False, server_default=""),
        sa.Column("mitigating_controls_json", JSONType, nullable=False),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("remediation_steps", sa.Text(), nullable=False, server_default=""),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "asset_id",
            "technology_id",
            "cve_id",
            name="uq_vulns_asset_tech_cve",
        ),
    )
    op.create_index("ix_vulnerabilities_asset_id", "vulnerabilities", ["asset_id"])
    op.create_index("ix_vulnerabilities_technology_id", "vulnerabilities", ["technology_id"])
    op.create_index("ix_vulnerabilities_cve_id", "vulnerabilities", ["cve_id"])
    op.create_index("ix_vulnerabilities_is_cisa_kev", "vulnerabilities", ["is_cisa_kev"])
    op.create_index("ix_vulnerabilities_ai_verdict", "vulnerabilities", ["ai_verdict"])
    op.create_index("ix_vulns_verdict_kev", "vulnerabilities", ["ai_verdict", "is_cisa_kev"])
    op.create_index("ix_vulns_epss", "vulnerabilities", ["epss_score"])


def downgrade() -> None:
    op.drop_table("vulnerabilities")
    op.drop_table("technologies")
