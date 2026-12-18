"""Pydantic v2 schemas for Phase 4 Supply Chain, Attack Surface Graph, B-RISC & Drift."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class ThirdPartyResponse(BaseModel):
    """Serialized 3rd-party or 4th-party supply-chain vendor."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    vendor_name: str
    domain: str
    category: str
    tier: str
    risk_score: float
    risk_factors_json: List[Dict[str, Any]] = Field(default_factory=list)
    evidence_json: Dict[str, Any] = Field(default_factory=dict)
    first_seen: datetime
    last_seen: datetime


class ThirdPartyListResponse(BaseModel):
    """Supply-chain inventory summary."""

    total: int
    third_party_count: int
    fourth_party_count: int
    items: List[ThirdPartyResponse]


class GraphNodeSchema(BaseModel):
    id: str
    raw_id: str
    node_type: str
    label: str
    risk_score: float
    metadata: Dict[str, Any] = Field(default_factory=dict)


class GraphEdgeSchema(BaseModel):
    id: str
    source: str
    target: str
    relationship: str
    confidence_score: float
    evidence_json: Dict[str, Any] = Field(default_factory=dict)


class AttackGraphResponse(BaseModel):
    """Full typed Attack Surface Graph JSON payload."""

    org_id: str
    org_name: str
    backend: str
    nodes: List[GraphNodeSchema]
    edges: List[GraphEdgeSchema]
    stats: Dict[str, Any]


class BreachSimulationRequest(BaseModel):
    """Request to run What-If Breach Simulation from any vendor, asset, tech, or CVE."""

    vendor_or_node_id: str = Field(
        ...,
        min_length=2,
        examples=["cdnjs.cloudflare.com"],
        description="Composite graph node ID, DB UUID, vendor domain/name, asset hostname, or CVE ID.",
    )


class BreachSimulationResponse(BaseModel):
    """Blast radius traversal result, ranked attack paths & remediation playbook."""

    org_id: str
    org_name: str
    simulated_entry_node: GraphNodeSchema
    blast_radius_summary: Dict[str, Any]
    blast_radius_nodes: List[GraphNodeSchema]
    blast_radius_edges: List[Dict[str, Any]]
    attack_paths: List[Dict[str, Any]]
    impact_narrative: str
    remediation_playbook: List[str]


class PrioritizedRiskItem(BaseModel):
    """Single B-RISC prioritized risk finding with transparent 5-factor breakdown."""

    rank: int
    risk_id: str
    org_id: str
    risk_type: str
    title: str
    asset_id: Optional[str] = None
    asset_hostname: str
    environment: str
    brisc_score: float
    severity_tier: str
    score_breakdown: Dict[str, Any]
    summary: str
    recommended_action: str
    evidence_json: Dict[str, Any] = Field(default_factory=dict)


class PrioritizedRiskListResponse(BaseModel):
    """Ranked B-RISC risk queue."""

    total: int
    tier_counts: Dict[str, int]
    formula: str
    items: List[PrioritizedRiskItem]


class DriftEventResponse(BaseModel):
    """Single 'What Changed Today' scan-diff drift event."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    previous_scan_id: Optional[str] = None
    current_scan_id: str
    event_type: str
    severity: str
    title: str
    before_json: Dict[str, Any] = Field(default_factory=dict)
    after_json: Dict[str, Any] = Field(default_factory=dict)
    detected_at: datetime


class DriftTimelineResponse(BaseModel):
    """Timeline feed of drift events for an organization."""

    org_id: str
    total: int
    counts_by_type: Dict[str, int]
    counts_by_severity: Dict[str, int]
    items: List[DriftEventResponse]


class ManualDriftDiffRequest(BaseModel):
    """Optional scan IDs for manual scan-diff trigger (defaults to latest 2 completed scans)."""

    previous_scan_id: Optional[str] = None
    current_scan_id: Optional[str] = None
