"""Pydantic v2 schemas for Phase 8: Benchmarks, Remediation Tickets, SIEM/ITSM & Audit Logs."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.operations import FindingType, OwnerTeam, TicketStatus


# ---------------------------------------------------------------------------
# Controlled AI-vs-Baseline Evaluation Benchmark Schemas
# ---------------------------------------------------------------------------


class BenchmarkMetricPair(BaseModel):
    metric_key: str
    label: str
    unit: str
    baseline_value: float
    aegisgraph_value: float
    delta: float
    higher_is_better: bool = True
    explanation: str


class BenchmarkCategoryReport(BaseModel):
    category_id: str
    title: str
    summary: str
    metrics: List[BenchmarkMetricPair]
    details: Dict[str, Any] = Field(default_factory=dict)


class EvaluationBenchmarkResponse(BaseModel):
    org_id: str
    org_name: str
    evaluated_at: datetime
    dataset_version: str
    dataset_summary: Dict[str, int]
    headline_comparison: Dict[str, Any]
    categories: List[BenchmarkCategoryReport]
    confidence_calibration: Dict[str, Any]
    live_operational_telemetry: Dict[str, Any]


# ---------------------------------------------------------------------------
# Remediation Ticket Workflow Schemas
# ---------------------------------------------------------------------------


class RemediationTicketCreate(BaseModel):
    org_id: str
    finding_type: str = Field(..., description="CVE | SUPPLY_CHAIN | SHADOW_ASSET | DRIFT | THREAT_LEAD")
    finding_id: str = Field(..., min_length=1, max_length=255)
    title: str = Field(..., min_length=3, max_length=512)
    severity: str = Field(default="HIGH")
    owner_team: Optional[str] = Field(default=None)
    external_ref: Optional[str] = Field(default=None, max_length=64)
    notes: Optional[str] = Field(default=None, max_length=2000)

    @field_validator("finding_type")
    @classmethod
    def _validate_finding_type(cls, value: str) -> str:
        allowed = {v.value for v in FindingType}
        cleaned = value.strip().upper()
        if cleaned not in allowed:
            raise ValueError(f"Invalid finding_type '{value}'. Allowed: {sorted(allowed)}")
        return cleaned

    @field_validator("severity")
    @classmethod
    def _validate_severity(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if cleaned not in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return "HIGH"
        return cleaned

    @field_validator("owner_team")
    @classmethod
    def _validate_team(cls, value: Optional[str]) -> Optional[str]:
        if value is None or not value.strip():
            return None
        allowed = {v.value for v in OwnerTeam}
        if value.strip() not in allowed:
            raise ValueError(f"Invalid owner_team '{value}'. Allowed: {sorted(allowed)}")
        return value.strip()


class RemediationTicketUpdate(BaseModel):
    status: Optional[str] = None
    owner_team: Optional[str] = None
    notes: Optional[str] = Field(default=None, max_length=2000)

    @field_validator("status")
    @classmethod
    def _validate_status(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        allowed = {v.value for v in TicketStatus}
        cleaned = value.strip().upper()
        if cleaned not in allowed:
            raise ValueError(f"Invalid status '{value}'. Allowed: {sorted(allowed)}")
        return cleaned

    @field_validator("owner_team")
    @classmethod
    def _validate_owner_team(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        allowed = {v.value for v in OwnerTeam}
        if value.strip() not in allowed:
            raise ValueError(f"Invalid owner_team '{value}'. Allowed: {sorted(allowed)}")
        return value.strip()


class RemediationTicketResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    finding_type: str
    finding_id: str
    title: str
    severity: str
    owner_team: str
    status: str
    sla_due_at: datetime
    external_ref: str
    notes: Optional[str] = None
    created_at: datetime
    updated_at: datetime


class RemediationTicketListResponse(BaseModel):
    total: int
    counts_by_status: Dict[str, int]
    counts_by_team: Dict[str, int]
    items: List[RemediationTicketResponse]


# ---------------------------------------------------------------------------
# ITSM Webhook Preview & Immutable Audit Trail Schemas
# ---------------------------------------------------------------------------


class ITSMPreviewRequest(BaseModel):
    org_id: Optional[str] = None
    target_system: str = Field(default="jira", description="jira | servicenow")
    finding_type: str = Field(default="CVE")
    finding_id: str = Field(..., min_length=1)
    title: str = Field(..., min_length=3)
    severity: str = Field(default="HIGH")
    owner_team: str = Field(default="AppSec")
    summary: Optional[str] = None
    recommended_action: Optional[str] = None
    evidence_excerpt: Optional[str] = None


class ITSMPreviewResponse(BaseModel):
    target_system: str
    simulated_endpoint: str
    http_method: str
    headers: Dict[str, str]
    payload: Dict[str, Any]
    generated_at: datetime


class AuditLogResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: Optional[str] = None
    actor_role: str
    action_type: str
    target: str
    details_json: Dict[str, Any]
    timestamp: datetime


class AuditLogListResponse(BaseModel):
    total: int
    counts_by_role: Dict[str, int]
    counts_by_action: Dict[str, int]
    items: List[AuditLogResponse]
