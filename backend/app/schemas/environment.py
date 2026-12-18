"""Pydantic v2 schemas for Phase 2 Environment Classification Summary."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class ExposedNonProdAlert(BaseModel):
    """High-priority alert for a publicly reachable UAT/QA/Dev/Testing/Sandbox asset."""

    asset_id: str
    org_id: str
    hostname: str
    asset_type: str
    environment: str
    env_confidence: float
    is_shadow: bool
    cdn_waf: Optional[str] = None
    ip_addresses: List[str] = Field(default_factory=list)
    env_evidence_json: List[Dict[str, Any]] = Field(default_factory=list)


class EnvironmentSummaryResponse(BaseModel):
    """Aggregated counts per lifecycle environment + exposed non-prod alerts."""

    total_assets: int
    exposed_non_prod_count: int
    counts_by_environment: Dict[str, int]
    exposed_non_prod_alerts: List[ExposedNonProdAlert]
