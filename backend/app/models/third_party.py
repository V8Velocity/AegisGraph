"""Third-Party & 4th-Party Supply-Chain Vendor ORM model (Phase 4 — Task 4)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List

from sqlalchemy import (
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


class VendorCategory(str, Enum):
    """Normalized supply-chain vendor categories."""

    CDN = "CDN"
    PAYMENT_GATEWAY = "Payment Gateway"
    ANALYTICS = "Analytics"
    CRM_CHAT = "CRM/Chat"
    CLOUD_DNS = "Cloud/DNS"
    AUTH_SSO = "Auth/SSO"
    OPEN_SOURCE_JS = "Open-Source JS"
    EMAIL_SAAS = "Email/SaaS"


class VendorTier(str, Enum):
    """Direct 3rd-Party vs. transitive 4th-Party supply-chain tier."""

    THIRD_PARTY = "3rd-Party"
    FOURTH_PARTY = "4th-Party"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ThirdParty(Base):
    """External 3rd-party or 4th-party vendor dependency with risk factors & evidence."""

    __tablename__ = "third_parties"
    __table_args__ = (
        UniqueConstraint("org_id", "domain", name="uq_third_parties_org_domain"),
        Index("ix_third_parties_org_tier", "org_id", "tier"),
        Index("ix_third_parties_org_risk", "org_id", "risk_score"),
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
    vendor_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    domain: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    category: Mapped[str] = mapped_column(
        String(64), nullable=False, default=VendorCategory.CLOUD_DNS.value, index=True
    )
    tier: Mapped[str] = mapped_column(
        String(32), nullable=False, default=VendorTier.THIRD_PARTY.value, index=True
    )
    risk_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0, index=True)
    risk_factors_json: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSONType, nullable=False, default=list
    )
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
        "Organization", back_populates="third_parties"
    )

    def __repr__(self) -> str:
        return (
            f"<ThirdParty vendor={self.vendor_name!r} domain={self.domain!r} "
            f"tier={self.tier} risk={self.risk_score:.1f}>"
        )
