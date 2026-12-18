"""Initial Phase 1 schema: organizations, scans, assets, asset_snapshots.

Revision ID: 0001_initial_phase1
Revises:
Create Date: 2026-12-15 15:15:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_phase1"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    op.create_table(
        "organizations",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("primary_domains", JSONType, nullable=False),
        sa.Column("allowed_scope", JSONType, nullable=False),
        sa.Column("known_inventory", JSONType, nullable=False),
        sa.Column("expected_tls_orgs", JSONType, nullable=False),
        sa.Column("brand_favicon_hashes", JSONType, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_organizations_name", "organizations", ["name"], unique=True)

    op.create_table(
        "scans",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("mode", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("target_domains", JSONType, nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("summary_json", JSONType, nullable=False),
        sa.Column("error_message", sa.Text(), nullable=True),
    )
    op.create_index("ix_scans_org_id", "scans", ["org_id"])
    op.create_index("ix_scans_status", "scans", ["status"])

    op.create_table(
        "assets",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "org_id",
            sa.String(length=36),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("hostname", sa.String(length=255), nullable=False),
        sa.Column("asset_type", sa.String(length=32), nullable=False),
        sa.Column("is_shadow", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("attribution_confidence", sa.Float(), nullable=False, server_default="0"),
        sa.Column("attribution_signals_json", JSONType, nullable=False),
        sa.Column("ip_addresses", JSONType, nullable=False),
        sa.Column("asn", sa.String(length=128), nullable=True),
        sa.Column("cloud_provider", sa.String(length=128), nullable=True),
        sa.Column("cdn_waf", sa.String(length=128), nullable=True),
        sa.Column("tls_metadata_json", JSONType, nullable=False),
        sa.Column("favicon_hash", sa.String(length=64), nullable=True),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.UniqueConstraint("org_id", "hostname", name="uq_assets_org_hostname"),
    )
    op.create_index("ix_assets_org_id", "assets", ["org_id"])
    op.create_index("ix_assets_hostname", "assets", ["hostname"])
    op.create_index("ix_assets_asset_type", "assets", ["asset_type"])
    op.create_index("ix_assets_is_shadow", "assets", ["is_shadow"])
    op.create_index("ix_assets_attribution_confidence", "assets", ["attribution_confidence"])
    op.create_index("ix_assets_favicon_hash", "assets", ["favicon_hash"])
    op.create_index("ix_assets_org_shadow", "assets", ["org_id", "is_shadow"])
    op.create_index("ix_assets_org_confidence", "assets", ["org_id", "attribution_confidence"])

    op.create_table(
        "asset_snapshots",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column(
            "scan_id",
            sa.String(length=36),
            sa.ForeignKey("scans.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "asset_id",
            sa.String(length=36),
            sa.ForeignKey("assets.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("raw_state_json", JSONType, nullable=False),
        sa.Column("captured_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_asset_snapshots_scan_id", "asset_snapshots", ["scan_id"])
    op.create_index("ix_asset_snapshots_asset_id", "asset_snapshots", ["asset_id"])
    op.create_index("ix_asset_snapshots_scan_asset", "asset_snapshots", ["scan_id", "asset_id"])


def downgrade() -> None:
    op.drop_table("asset_snapshots")
    op.drop_table("assets")
    op.drop_table("scans")
    op.drop_table("organizations")
