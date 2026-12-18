"""Pydantic v2 schemas for Passive Discovery Scans."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.core.guardrails import ScanMode


class ScanStartRequest(BaseModel):
    """Request payload to start a guardrail-enforced passive discovery scan."""

    org_id: str = Field(..., description="UUID of the registered Organization.")
    mode: ScanMode = Field(
        default=ScanMode.SNAPSHOT_REPLAY,
        description="Execution mode: 'live_passive' (real passive OSINT) or 'snapshot_replay' (offline deterministic fixture).",
    )
    target_domains: Optional[List[str]] = Field(
        default=None,
        examples=[["aubank.in"]],
        description="Optional subset of domains to scan. Defaults to organization's primary_domains. Validated strictly against allowlist.",
    )
    snapshot_variant: Optional[str] = Field(
        default=None,
        examples=["drift_demo"],
        description="Optional offline replay variant (e.g. 'drift_demo' for Day-2 scan-diff testing).",
    )


class ScanResponse(BaseModel):
    """Serialized Scan status and summary payload."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    mode: str
    status: str
    target_domains: List[str]
    started_at: datetime
    completed_at: Optional[datetime] = None
    summary_json: Dict[str, Any] = Field(default_factory=dict)
    error_message: Optional[str] = None
