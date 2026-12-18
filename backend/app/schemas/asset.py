"""Pydantic v2 schemas for Discovered Assets and Evidence Payloads."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class AssetResponse(BaseModel):
    """Full attributed external asset record including structured audit evidence."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    hostname: str
    asset_type: str
    is_shadow: bool
    attribution_confidence: float
    attribution_signals_json: Dict[str, Any] = Field(default_factory=dict)
    ip_addresses: List[str] = Field(default_factory=list)
    asn: Optional[str] = None
    cloud_provider: Optional[str] = None
    cdn_waf: Optional[str] = None
    tls_metadata_json: Dict[str, Any] = Field(default_factory=dict)
    favicon_hash: Optional[str] = None
    first_seen: datetime
    last_seen: datetime
    evidence_json: Dict[str, Any] = Field(default_factory=dict)
    # Phase 2 Environment Classification fields
    environment: str = "Unknown"
    env_confidence: float = 0.0
    env_evidence_json: List[Dict[str, Any]] = Field(default_factory=list)
    is_exposed_non_prod: bool = False


class AssetListResponse(BaseModel):
    """Paginated & filterable asset inventory response."""

    total: int
    shadow_count: int
    items: List[AssetResponse]
