"""Detected Technology & Version Drift ORM model (Phase 3 — Task 3)."""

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


class TechCategory(str, Enum):
    """Normalized technology stack categories."""

    WEB_SERVER = "Web Server"
    FRAMEWORK = "Framework"
    CMS = "CMS"
    DATABASE = "Database"
    OS = "OS"
    LANGUAGE = "Language"
    CLOUD_CDN = "Cloud/CDN"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Technology(Base):
    """Passively fingerprinted technology, normalized CPE 2.3 string, and version drift."""

    __tablename__ = "technologies"
    __table_args__ = (
        UniqueConstraint(
            "asset_id",
            "category",
            "product_name",
            name="uq_technologies_asset_cat_product",
        ),
        Index("ix_technologies_asset_changed", "asset_id", "version_changed"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    asset_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    category: Mapped[str] = mapped_column(
        String(32), nullable=False, default=TechCategory.WEB_SERVER.value, index=True
    )
    product_name: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    raw_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    normalized_cpe: Mapped[Optional[str]] = mapped_column(
        String(255), nullable=True, index=True
    )
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    evidence_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    previous_version: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    version_changed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    asset: Mapped["Asset"] = relationship("Asset", back_populates="technologies")
    vulnerabilities: Mapped[List["Vulnerability"]] = relationship(
        "Vulnerability", back_populates="technology", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return (
            f"<Technology product={self.product_name!r} version={self.raw_version!r} "
            f"cpe={self.normalized_cpe!r}>"
        )
