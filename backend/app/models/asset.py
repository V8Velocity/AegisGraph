"""Discovered external asset model with attribution signals and audit evidence."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    JSON,
    String,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


class AssetType(str, Enum):
    """Normalized categories of externally observable assets."""

    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    IP = "ip"
    PORTAL = "portal"
    BUCKET = "bucket"


class AssetEnvironment(str, Enum):
    """Lifecycle environment classification of an external asset."""

    PRODUCTION = "Production"
    UAT = "UAT"
    QA = "QA"
    DEVELOPMENT = "Development"
    TESTING = "Testing"
    SANDBOX = "Sandbox"
    UNKNOWN = "Unknown"


NON_PROD_ENVIRONMENTS = {
    AssetEnvironment.UAT.value,
    AssetEnvironment.QA.value,
    AssetEnvironment.DEVELOPMENT.value,
    AssetEnvironment.TESTING.value,
    AssetEnvironment.SANDBOX.value,
}


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Asset(Base):
    """Normalized external asset attributed to an organization with full provenance."""

    __tablename__ = "assets"
    __table_args__ = (
        UniqueConstraint("org_id", "hostname", name="uq_assets_org_hostname"),
        Index("ix_assets_org_shadow", "org_id", "is_shadow"),
        Index("ix_assets_org_confidence", "org_id", "attribution_confidence"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    org_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    hostname: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    asset_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default=AssetType.SUBDOMAIN.value, index=True
    )
    is_shadow: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    attribution_confidence: Mapped[float] = mapped_column(
        Float, nullable=False, default=0.0, index=True
    )
    attribution_signals_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    ip_addresses: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    asn: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cloud_provider: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    cdn_waf: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    tls_metadata_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    favicon_hash: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    evidence_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )

    # Phase 2: Environment Classification & Exposed Non-Production Alerting
    environment: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=AssetEnvironment.UNKNOWN.value,
        index=True,
    )
    env_confidence: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    env_evidence_json: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSONType, nullable=False, default=list
    )
    is_exposed_non_prod: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )

    organization: Mapped["Organization"] = relationship("Organization", back_populates="assets")
    snapshots: Mapped[List["AssetSnapshot"]] = relationship(
        "AssetSnapshot", back_populates="asset", cascade="all, delete-orphan"
    )
    apis: Mapped[List["APIInventory"]] = relationship(
        "APIInventory", back_populates="asset", cascade="all, delete-orphan"
    )
    technologies: Mapped[List["Technology"]] = relationship(
        "Technology", back_populates="asset", cascade="all, delete-orphan"
    )
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="asset", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return (
            f"<Asset hostname={self.hostname!r} type={self.asset_type} "
            f"shadow={self.is_shadow} conf={self.attribution_confidence:.2f}>"
        )
