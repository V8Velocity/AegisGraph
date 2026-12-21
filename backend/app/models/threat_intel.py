"""Lawful Threat Intelligence, Leak Lead & Vendor Advisory ORM model (Phase 7 — Workstreams D/E/F)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

from sqlalchemy import (
    DateTime,
    Float,
    ForeignKey,
    Index,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


class ThreatIntelCategory(str, Enum):
    """Normalized lawful external threat-intelligence lead categories."""

    IOC_REPUTATION = "IOC_REPUTATION"
    LAWFUL_LEAK_MENTION = "LAWFUL_LEAK_MENTION"
    PUBLIC_CODE_EXPOSURE = "PUBLIC_CODE_EXPOSURE"
    RANSOMWARE_ADVISORY = "RANSOMWARE_ADVISORY"
    VENDOR_ADVISORY = "VENDOR_ADVISORY"
    OSS_SUPPLY_RISK = "OSS_SUPPLY_RISK"


class ThreatIntelSeverity(str, Enum):
    """Severity rating for correlated threat intelligence leads."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class VerificationStatus(str, Enum):
    """Mandatory analyst verification workflow (all raw leads default to UNCORROBORATED_LEAD)."""

    UNCORROBORATED_LEAD = "UNCORROBORATED_LEAD"
    ANALYST_CONFIRMED = "ANALYST_CONFIRMED"
    DISMISSED = "DISMISSED"


class SourceReliability(str, Enum):
    """Qualitative reliability tier of the lawful intelligence feed/source."""

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ThreatIntelLead(Base):
    """
    Lawful external threat-intelligence, public leak-mention, IOC reputation,
    and vendor/OSS advisory lead linked to discovered bank assets or vendors.

    Banking Safety Rule:
      - NEVER stores raw passwords, OTPs, secrets, or unmasked PII.
      - Every newly ingested lead defaults to `verification_status = UNCORROBORATED_LEAD`
        until explicitly confirmed or dismissed by a security analyst.
    """

    __tablename__ = "threat_intel_leads"
    __table_args__ = (
        UniqueConstraint(
            "org_id",
            "category",
            "indicator_value",
            "source_name",
            name="uq_threat_intel_org_cat_ind_src",
        ),
        Index("ix_threat_intel_org_cat_status", "org_id", "category", "verification_status"),
        Index("ix_threat_intel_org_sev", "org_id", "severity"),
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
    asset_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("assets.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    vendor_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("third_parties.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    indicator_value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(
        String(16), nullable=False, default=ThreatIntelSeverity.MEDIUM.value, index=True
    )
    verification_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=VerificationStatus.UNCORROBORATED_LEAD.value,
        index=True,
    )
    source_name: Mapped[str] = mapped_column(String(255), nullable=False)
    source_reliability: Mapped[str] = mapped_column(
        String(16), nullable=False, default=SourceReliability.MEDIUM.value
    )
    observed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.5)
    safe_excerpt: Mapped[str] = mapped_column(Text, nullable=False, default="")
    evidence_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    recommended_action: Mapped[str] = mapped_column(Text, nullable=False, default="")
    analyst_rationale: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    organization: Mapped["Organization"] = relationship(
        "Organization", back_populates="threat_intel_leads"
    )

    def __repr__(self) -> str:
        return (
            f"<ThreatIntelLead category={self.category} indicator={self.indicator_value!r} "
            f"status={self.verification_status} severity={self.severity}>"
        )
