"""Phase 8 ORM models: Remediation Tickets & Immutable RBAC Audit Logs (Workstream H)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

from sqlalchemy import (
    DateTime,
    ForeignKey,
    Index,
    JSON,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


class FindingType(str, Enum):
    """Normalized finding categories eligible for remediation tracking."""

    CVE = "CVE"
    SUPPLY_CHAIN = "SUPPLY_CHAIN"
    SHADOW_ASSET = "SHADOW_ASSET"
    DRIFT = "DRIFT"
    THREAT_LEAD = "THREAT_LEAD"


class OwnerTeam(str, Enum):
    """Banking remediation owner teams."""

    APPSEC = "AppSec"
    CLOUD_INFRA = "Cloud Infra"
    VENDOR_RISK_TPRM = "Vendor Risk / TPRM"
    SOC_L2 = "SOC L2"


class TicketStatus(str, Enum):
    """Remediation lifecycle states."""

    OPEN = "OPEN"
    IN_PROGRESS = "IN_PROGRESS"
    MITIGATED = "MITIGATED"
    ACCEPTED_RISK = "ACCEPTED_RISK"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class RemediationTicket(Base):
    """Actionable remediation ticket linked to any AegisGraph finding with SLA & ITSM ref."""

    __tablename__ = "remediation_tickets"
    __table_args__ = (
        Index("ix_remediation_tickets_org_status", "org_id", "status"),
        Index("ix_remediation_tickets_org_team", "org_id", "owner_team"),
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
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="HIGH", index=True)
    owner_team: Mapped[str] = mapped_column(
        String(64), nullable=False, default=OwnerTeam.APPSEC.value, index=True
    )
    status: Mapped[str] = mapped_column(
        String(32), nullable=False, default=TicketStatus.OPEN.value, index=True
    )
    sla_due_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    external_ref: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    organization: Mapped["Organization"] = relationship(
        "Organization", back_populates="remediation_tickets"
    )

    def __repr__(self) -> str:
        return (
            f"<RemediationTicket ref={self.external_ref!r} type={self.finding_type} "
            f"status={self.status} team={self.owner_team!r}>"
        )


class AuditLog(Base):
    """
    Append-only immutable audit log recording every sensitive platform action:
    scope authorizations, scan triggers, allowlist rejections, RBAC denials,
    analyst lead corroborations, ticket mutations, and SIEM/ITSM exports.
    """

    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("ix_audit_logs_org_ts", "org_id", "timestamp"),
        Index("ix_audit_logs_action_ts", "action_type", "timestamp"),
    )

    id: Mapped[str] = mapped_column(
        String(36),
        primary_key=True,
        default=lambda: str(uuid.uuid4()),
    )
    org_id: Mapped[Optional[str]] = mapped_column(
        String(36),
        ForeignKey("organizations.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    actor_role: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    action_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target: Mapped[str] = mapped_column(String(512), nullable=False)
    details_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, index=True
    )

    def __repr__(self) -> str:
        return f"<AuditLog role={self.actor_role} action={self.action_type} target={self.target!r}>"
