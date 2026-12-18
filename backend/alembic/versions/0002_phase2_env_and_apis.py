"""Phase 2 schema: environment classification columns on assets + apis inventory table.

Revision ID: 0002_phase2_env_and_apis
Revises: 0001_initial_phase1
Create Date: 2026-12-15 17:45:00
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision: str = "0002_phase2_env_and_apis"
down_revision: Union[str, None] = "0001_initial_phase1"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

JSONType = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")


def upgrade() -> None:
    # 1. Extend assets table with Environment Classification fields
    op.add_column(
        "assets",
        sa.Column(
            "environment",
            sa.String(length=32),
            nullable=False,
            server_default="Unknown",
        ),
    )
    op.add_column(
        "assets",
        sa.Column(
            "env_confidence",
            sa.Float(),
            nullable=False,
            server_default="0",
        ),
    )
    op.add_column(
        "assets",
        sa.Column(
            "env_evidence_json",
            JSONType,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
    )
    op.add_column(
        "assets",
        sa.Column(
            "is_exposed_non_prod",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )
    op.create_index("ix_assets_environment", "assets", ["environment"])
    op.create_index("ix_assets_is_exposed_non_prod", "assets", ["is_exposed_non_prod"])

    # 2. Create apis table for Organization-Wide Website & Shadow API Inventory
    op.create_table(
        "apis",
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
        sa.Column("endpoint_url", sa.String(length=1024), nullable=False),
        sa.Column("protocol", sa.String(length=32), nullable=False, server_default="Unknown"),
        sa.Column("api_version", sa.String(length=64), nullable=True),
        sa.Column(
            "auth_mechanism",
            sa.String(length=64),
            nullable=False,
            server_default="Unknown",
        ),
        sa.Column("is_documented", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("is_shadow_api", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column(
            "exposure_level",
            sa.String(length=32),
            nullable=False,
            server_default="Public",
        ),
        sa.Column(
            "discovery_source",
            sa.String(length=64),
            nullable=False,
            server_default="JS_AST_Bundle",
        ),
        sa.Column("evidence_json", JSONType, nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False, server_default="0"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "org_id",
            "asset_id",
            "endpoint_url",
            name="uq_apis_org_asset_endpoint",
        ),
    )
    op.create_index("ix_apis_org_id", "apis", ["org_id"])
    op.create_index("ix_apis_asset_id", "apis", ["asset_id"])
    op.create_index("ix_apis_protocol", "apis", ["protocol"])
    op.create_index("ix_apis_auth_mechanism", "apis", ["auth_mechanism"])
    op.create_index("ix_apis_is_documented", "apis", ["is_documented"])
    op.create_index("ix_apis_is_shadow_api", "apis", ["is_shadow_api"])
    op.create_index("ix_apis_exposure_level", "apis", ["exposure_level"])
    op.create_index("ix_apis_discovery_source", "apis", ["discovery_source"])
    op.create_index("ix_apis_org_shadow", "apis", ["org_id", "is_shadow_api"])
    op.create_index("ix_apis_org_protocol", "apis", ["org_id", "protocol"])
    op.create_index("ix_apis_org_exposure", "apis", ["org_id", "exposure_level"])


def downgrade() -> None:
    op.drop_table("apis")
    op.drop_index("ix_assets_is_exposed_non_prod", table_name="assets")
    op.drop_index("ix_assets_environment", table_name="assets")
    op.drop_column("assets", "is_exposed_non_prod")
    op.drop_column("assets", "env_evidence_json")
    op.drop_column("assets", "env_confidence")
    op.drop_column("assets", "environment")
