"""Pydantic v2 schemas for Phase 2 API & Shadow API Inventory."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class APIInventoryResponse(BaseModel):
    """Serialized discovered API or Shadow API record with forensic evidence."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    asset_id: str
    endpoint_url: str
    protocol: str
    api_version: Optional[str] = None
    auth_mechanism: str
    is_documented: bool
    is_shadow_api: bool
    exposure_level: str
    discovery_source: str
    evidence_json: Dict[str, Any] = Field(default_factory=dict)
    confidence_score: float
    first_seen: datetime
    last_seen: datetime


class APIInventoryListResponse(BaseModel):
    """Filterable API inventory listing with summary metrics."""

    total: int
    shadow_api_count: int
    documented_count: int
    internal_leaked_count: int
    items: List[APIInventoryResponse]
