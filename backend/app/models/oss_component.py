"""Open-Source Software (OSS) Dependency & License Risk ORM model (Phase 7 — Workstream D)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean,
    DateTime,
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


class OSSEcosystem(str, Enum):
    """Package / runtime ecosystem for passively observed OSS dependencies."""

    NPM = "npm"
    CDN_JS = "cdn-js"
    PYTHON = "python"
    SERVER_LIB = "server-lib"


class LicenseRisk(str, Enum):
    """Enterprise banking open-source license compliance risk tier."""

    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class OSSComponent(Base):
    """Passively observed open-source package/library with version, license & CVE provenance."""

    __tablename__ = "oss_components"
    __table_args__ = (
        UniqueConstraint(
            "org_id",
            "asset_id",
            "package_name",
            "ecosystem",
            name="uq_oss_comp_org_asset_pkg_eco",
        ),
        Index("ix_oss_comp_org_risk", "org_id", "license_risk"),
        Index("ix_oss_comp_org_outdated", "org_id", "is_outdated"),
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
    asset_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    package_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ecosystem: Mapped[str] = mapped_column(
        String(32), nullable=False, default=OSSEcosystem.CDN_JS.value, index=True
    )
    license_type: Mapped[str] = mapped_column(String(64), nullable=False, default="Unknown")
    license_risk: Mapped[str] = mapped_column(
        String(16), nullable=False, default=LicenseRisk.LOW.value, index=True
    )
    is_outdated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    is_malicious_flagged: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )
    linked_cves_json: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    evidence_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    organization: Mapped["Organization"] = relationship(
        "Organization", back_populates="oss_components"
    )

    def __repr__(self) -> str:
        return (
            f"<OSSComponent pkg={self.package_name!r} version={self.version!r} "
            f"ecosystem={self.ecosystem} license={self.license_type} risk={self.license_risk}>"
        )
