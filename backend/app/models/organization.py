"""Organization model storing authorized external scope and CMDB seed inventory."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, List

from sqlalchemy import DateTime, JSON, String
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Organization(Base):
    """Registered target organization (e.g., AU Small Finance Bank) with strict scope."""

    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False, unique=True, index=True)
    primary_domains: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    allowed_scope: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    known_inventory: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    expected_tls_orgs: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    brand_favicon_hashes: Mapped[List[str]] = mapped_column(JSONType, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    scans: Mapped[List["Scan"]] = relationship(
        "Scan", back_populates="organization", cascade="all, delete-orphan"
    )
    assets: Mapped[List["Asset"]] = relationship(
        "Asset", back_populates="organization", cascade="all, delete-orphan"
    )
    apis: Mapped[List["APIInventory"]] = relationship(
        "APIInventory", back_populates="organization", cascade="all, delete-orphan"
    )
    third_parties: Mapped[List["ThirdParty"]] = relationship(
        "ThirdParty", back_populates="organization", cascade="all, delete-orphan"
    )
    dependency_edges: Mapped[List["DependencyEdge"]] = relationship(
        "DependencyEdge", back_populates="organization", cascade="all, delete-orphan"
    )
    drift_events: Mapped[List["DriftEvent"]] = relationship(
        "DriftEvent", back_populates="organization", cascade="all, delete-orphan"
    )
    threat_intel_leads: Mapped[List["ThreatIntelLead"]] = relationship(
        "ThreatIntelLead", back_populates="organization", cascade="all, delete-orphan"
    )
    oss_components: Mapped[List["OSSComponent"]] = relationship(
        "OSSComponent", back_populates="organization", cascade="all, delete-orphan"
    )
    remediation_tickets: Mapped[List["RemediationTicket"]] = relationship(
        "RemediationTicket", back_populates="organization", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<Organization id={self.id} name={self.name!r}>"
