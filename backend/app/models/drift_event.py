"""Continuous Monitoring & Scan-Diff Drift Event ORM model (Phase 4 — Task 5)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

from sqlalchemy import DateTime, ForeignKey, Index, JSON, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


class DriftEventType(str, Enum):
    """Structured change categories detected across scans."""

    NEW_ASSET = "NEW_ASSET"
    NEW_SHADOW_ASSET = "NEW_SHADOW_ASSET"
    EXPOSED_NON_PROD = "EXPOSED_NON_PROD"
    NEW_API = "NEW_API"
    TECH_VERSION_DRIFT = "TECH_VERSION_DRIFT"
    NEW_CVE = "NEW_CVE"
    CERT_EXPIRING = "CERT_EXPIRING"
    NEW_THIRD_PARTY = "NEW_THIRD_PARTY"
    CSP_WEAKENED = "CSP_WEAKENED"


class DriftSeverity(str, Enum):
    """Severity rating for continuous monitoring drift alerts."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DriftEvent(Base):
    """Auditable 'What Changed Since Last Scan' timeline event."""

    __tablename__ = "drift_events"
    __table_args__ = (
        Index("ix_drift_org_detected", "org_id", "detected_at"),
        Index("ix_drift_org_type_sev", "org_id", "event_type", "severity"),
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
    previous_scan_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    current_scan_id: Mapped[str] = mapped_column(
        String(36),
        ForeignKey("scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    event_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default=DriftSeverity.MEDIUM.value, index=True
    )
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    before_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    after_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    organization: Mapped["Organization"] = relationship(
        "Organization", back_populates="drift_events"
    )

    def __repr__(self) -> str:
        return (
            f"<DriftEvent type={self.event_type} severity={self.severity} "
            f"title={self.title!r}>"
        )
