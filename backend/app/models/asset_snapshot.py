"""Immutable per-scan asset state snapshot for Phase 4 continuous drift diffing."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import DateTime, ForeignKey, Index, JSON, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class AssetSnapshot(Base):
    """Point-in-time raw state of an asset captured during a specific scan."""

    __tablename__ = "asset_snapshots"
    __table_args__ = (
        Index("ix_asset_snapshots_scan_asset", "scan_id", "asset_id"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    asset_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("assets.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    raw_state_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    captured_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    scan: Mapped["Scan"] = relationship("Scan", back_populates="snapshots")
    asset: Mapped["Asset"] = relationship("Asset", back_populates="snapshots")

    def __repr__(self) -> str:
        return f"<AssetSnapshot scan_id={self.scan_id} asset_id={self.asset_id}>"
