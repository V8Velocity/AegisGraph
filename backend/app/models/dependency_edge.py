"""Typed Attack Surface Graph Edge ORM model (Phase 4 — Task 4)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict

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
from sqlalchemy.orm import Mapped, mapped_column, relationship as orm_relationship

from app.db.base import Base

JSONType = JSON().with_variant(JSONB(), "postgresql")


class GraphNodeType(str, Enum):
    """Typed entities participating in the AegisGraph Attack Surface Graph."""

    ORGANIZATION = "organization"
    ASSET = "asset"
    API = "api"
    TECHNOLOGY = "technology"
    VULNERABILITY = "vulnerability"
    THIRD_PARTY = "third_party"


class EdgeRelationship(str, Enum):
    """Directed relationship labels stored in dependency_edges."""

    OWNS = "OWNS"
    EXPOSES_API = "EXPOSES_API"
    RUNS_TECH = "RUNS_TECH"
    HAS_CVE = "HAS_CVE"
    DEPENDS_ON = "DEPENDS_ON"
    HOSTS_SCRIPT = "HOSTS_SCRIPT"
    ROUTES_VIA = "ROUTES_VIA"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class DependencyEdge(Base):
    """PostgreSQL-persisted directed edge backing the NetworkX Attack Surface Graph."""

    __tablename__ = "dependency_edges"
    __table_args__ = (
        UniqueConstraint(
            "org_id",
            "source_type",
            "source_id",
            "target_type",
            "target_id",
            "relationship",
            name="uq_dep_edges_org_src_tgt_rel",
        ),
        Index("ix_dep_edges_org_rel", "org_id", "relationship"),
        Index("ix_dep_edges_source", "source_type", "source_id"),
        Index("ix_dep_edges_target", "target_type", "target_id"),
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
    source_type: Mapped[str] = mapped_column(String(32), nullable=False)
    source_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), nullable=False)
    relationship: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=1.0)
    evidence_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, onupdate=_utcnow
    )

    organization: Mapped["Organization"] = orm_relationship(
        "Organization", back_populates="dependency_edges"
    )

    def __repr__(self) -> str:
        return (
            f"<DependencyEdge {self.source_type}:{self.source_id} "
            f"-[{self.relationship}]-> {self.target_type}:{self.target_id}>"
        )
