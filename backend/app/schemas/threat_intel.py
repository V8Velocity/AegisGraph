"""Pydantic v2 request/response schemas for Phase 7 Threat Intelligence & OSS Components."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.threat_intel import VerificationStatus


class ThreatIntelLeadResponse(BaseModel):
    """Single lawful threat-intelligence, leak-mention, IOC, or advisory lead."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    asset_id: Optional[str] = None
    asset_hostname: Optional[str] = None
    vendor_id: Optional[str] = None
    vendor_name: Optional[str] = None
    vendor_domain: Optional[str] = None
    category: str
    indicator_value: str
    title: str
    severity: str
    verification_status: str
    source_name: str
    source_reliability: str
    observed_at: datetime
    confidence_score: float
    safe_excerpt: str
    evidence_json: Dict[str, Any]
    recommended_action: str
    analyst_rationale: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime


class ThreatIntelListResponse(BaseModel):
    """Filterable threat-intelligence lead feed with status & category counters."""

    total: int
    uncorroborated_count: int
    confirmed_count: int
    dismissed_count: int
    counts_by_category: Dict[str, int]
    counts_by_severity: Dict[str, int]
    items: List[ThreatIntelLeadResponse]


class ThreatIntelStatusUpdateRequest(BaseModel):
    """Analyst workflow request to confirm or dismiss an uncorroborated lead."""

    verification_status: str = Field(
        ...,
        description="Target workflow state: ANALYST_CONFIRMED, DISMISSED, or UNCORROBORATED_LEAD.",
    )
    rationale: Optional[str] = Field(
        default=None,
        max_length=1000,
        description="Optional plain-English analyst rationale recorded in audit evidence.",
    )

    @field_validator("verification_status")
    @classmethod
    def _validate_status(cls, value: str) -> str:
        allowed = {v.value for v in VerificationStatus}
        cleaned = value.strip().upper()
        if cleaned not in allowed:
            raise ValueError(
                f"Invalid verification_status '{value}'. Must be one of {sorted(allowed)}."
            )
        return cleaned


class OSSComponentResponse(BaseModel):
    """Single passively observed OSS dependency with version, license & CVE provenance."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    asset_id: str
    asset_hostname: Optional[str] = None
    asset_environment: Optional[str] = None
    package_name: str
    version: Optional[str] = None
    ecosystem: str
    license_type: str
    license_risk: str
    is_outdated: bool
    is_malicious_flagged: bool
    linked_cves_json: List[str]
    evidence_json: Dict[str, Any]
    first_seen: datetime
    last_seen: datetime


class OSSComponentListResponse(BaseModel):
    """Filterable OSS dependency & license risk inventory."""

    total: int
    outdated_count: int
    high_license_risk_count: int
    malicious_flagged_count: int
    counts_by_license_risk: Dict[str, int]
    counts_by_ecosystem: Dict[str, int]
    items: List[OSSComponentResponse]
