"""Pydantic v2 schemas for Phase 3 Technologies, Vulnerabilities & Triage Funnel."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class TechnologyResponse(BaseModel):
    """Serialized fingerprinted technology with CPE 2.3 and version drift status."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    asset_id: str
    category: str
    product_name: str
    raw_version: Optional[str] = None
    normalized_cpe: Optional[str] = None
    confidence_score: float
    evidence_json: Dict[str, Any] = Field(default_factory=dict)
    previous_version: Optional[str] = None
    version_changed: bool
    first_seen: datetime
    last_seen: datetime


class TechnologyListResponse(BaseModel):
    """Filterable technology inventory response."""

    total: int
    version_changed_count: int
    items: List[TechnologyResponse]


class VulnerabilityResponse(BaseModel):
    """Serialized enriched CVE with CVSS, EPSS, CISA KEV & Stage 2 AI Judge verdict."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    asset_id: str
    technology_id: str
    cve_id: str
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None
    epss_score: Optional[float] = None
    epss_percentile: Optional[float] = None
    is_cisa_kev: bool
    raw_description: str
    ai_verdict: str
    ai_confidence: float
    ai_reasoning: str
    mitigating_controls_json: List[str] = Field(default_factory=list)
    evidence_json: Dict[str, Any] = Field(default_factory=dict)
    remediation_steps: str
    first_seen: datetime
    last_seen: datetime


class VulnerabilityListResponse(BaseModel):
    """Filterable vulnerability list with key triage counters."""

    total: int
    cisa_kev_count: int
    likely_exploitable_count: int
    needs_manual_review_count: int = 0
    false_positive_count: int
    mitigated_by_waf_count: int
    items: List[VulnerabilityResponse]


class TriageFunnelResponse(BaseModel):
    """Per-scan false-positive reduction funnel proving Phase 3 noise reduction."""

    scan_id: str
    org_id: str
    mode: str
    raw_cves_matched: int
    after_cpe_norm: int
    after_epss_kev: int
    verified_actionable: int
    noise_eliminated: int
    noise_reduction_pct: float
    verdict_breakdown: Dict[str, int]
    stage_explanations: List[Dict[str, Any]]
