"""Discovered API & Shadow API Inventory ORM model (Phase 2 — Task 2)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional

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


class APIProtocol(str, Enum):
    """Supported API wire protocols."""

    REST = "REST"
    GRAPHQL = "GraphQL"
    SOAP = "SOAP"
    UNKNOWN = "Unknown"


class AuthMechanism(str, Enum):
    """Passively inferred API authentication mechanisms."""

    OAUTH2_BEARER = "OAuth2/Bearer"
    API_KEY = "API Key"
    SESSION_COOKIE = "Session Cookie"
    BASIC = "Basic"
    NONE_UNAUTHENTICATED = "None/Unauthenticated"
    UNKNOWN = "Unknown"


class ExposureLevel(str, Enum):
    """External exposure classification for discovered endpoints."""

    PUBLIC = "Public"
    PARTNER = "Partner"
    INTERNAL_LEAKED = "Internal-Leaked"


class APIDiscoverySource(str, Enum):
    """Passive collector channel that discovered the endpoint."""

    OPENAPI_SWAGGER = "OpenAPI/Swagger"
    JS_AST_BUNDLE = "JS_AST_Bundle"
    CSP_HEADER = "CSP_Header"
    GRAPHQL_SCHEMA = "GraphQL_Schema"
    ROBOTS_SITEMAP = "Robots_Sitemap"


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class APIInventory(Base):
    """Organization-wide API and Shadow API inventory record with forensic evidence."""

    __tablename__ = "apis"
    __table_args__ = (
        UniqueConstraint(
            "org_id", "asset_id", "endpoint_url", name="uq_apis_org_asset_endpoint"
        ),
        Index("ix_apis_org_shadow", "org_id", "is_shadow_api"),
        Index("ix_apis_org_protocol", "org_id", "protocol"),
        Index("ix_apis_org_exposure", "org_id", "exposure_level"),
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
    endpoint_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    protocol: Mapped[str] = mapped_column(
        String(32), nullable=False, default=APIProtocol.UNKNOWN.value, index=True
    )
    api_version: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    auth_mechanism: Mapped[str] = mapped_column(
        String(64), nullable=False, default=AuthMechanism.UNKNOWN.value, index=True
    )
    is_documented: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )
    is_shadow_api: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, index=True
    )
    exposure_level: Mapped[str] = mapped_column(
        String(32), nullable=False, default=ExposureLevel.PUBLIC.value, index=True
    )
    discovery_source: Mapped[str] = mapped_column(
        String(64), nullable=False, default=APIDiscoverySource.JS_AST_BUNDLE.value, index=True
    )
    evidence_json: Mapped[Dict[str, Any]] = mapped_column(
        JSONType, nullable=False, default=dict
    )
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    first_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )
    last_seen: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow
    )

    organization: Mapped["Organization"] = relationship("Organization", back_populates="apis")
    asset: Mapped["Asset"] = relationship("Asset", back_populates="apis")

    def __repr__(self) -> str:
        return (
            f"<APIInventory endpoint={self.endpoint_url!r} protocol={self.protocol} "
            f"shadow={self.is_shadow_api} source={self.discovery_source}>"
        )
