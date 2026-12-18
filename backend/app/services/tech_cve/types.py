"""Shared typed dataclasses for Phase 3 Technology & CVE AI Triage pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class NormalizedCPE:
    """Result of normalizing a raw technology banner/version string into CPE 2.3."""

    product_key: str
    vendor: str
    product: str
    part: str  # 'a' (application), 'o' (operating system), 'h' (hardware)
    clean_version: Optional[str]
    cpe_uri: str
    os_backport_distro: Optional[str] = None
    match_method: str = "exact_map"


@dataclass
class DetectedTechnology:
    """Passively fingerprinted technology stack item for one asset."""

    category: str
    product_name: str
    raw_version: Optional[str]
    normalized_cpe: Optional[str]
    confidence_score: float
    evidence_json: Dict[str, Any] = field(default_factory=dict)
    os_backport_distro: Optional[str] = None


@dataclass
class CVERecord:
    """Normalized vulnerability candidate enriched from NVD, EPSS, and CISA KEV."""

    cve_id: str
    cvss_score: Optional[float]
    cvss_severity: Optional[str]
    epss_score: Optional[float]
    epss_percentile: Optional[float]
    is_cisa_kev: bool
    raw_description: str
    matched_cpe: str
    attack_vector: Optional[str] = None  # NETWORK / ADJACENT / LOCAL / PHYSICAL
    waf_mitigable: bool = False
    os_backport_applicable: bool = False
    requires_specific_module: Optional[str] = None
    affected_os: Optional[str] = None  # e.g. 'Windows' if Windows-only
    references: List[str] = field(default_factory=list)
    feed_source: str = "offline_fallback"


@dataclass
class AssetContextForJudge:
    """Strictly passive context passed to Stage 2 AI Judge (zero hallucination boundary)."""

    hostname: str
    environment: str
    is_shadow: bool
    is_exposed_non_prod: bool
    cdn_waf: Optional[str]
    cloud_provider: Optional[str]
    tls_metadata: Dict[str, Any] = field(default_factory=dict)
    security_headers: Dict[str, str] = field(default_factory=dict)
    response_headers: Dict[str, str] = field(default_factory=dict)
    exposed_api_count: int = 0
    shadow_api_count: int = 0
    detected_os_hints: List[str] = field(default_factory=list)


@dataclass
class JudgedVulnerability:
    """Final adjudicated CVE record ready for DB persistence."""

    cve: CVERecord
    ai_verdict: str
    ai_confidence: float
    ai_reasoning: str
    mitigating_controls: List[str] = field(default_factory=list)
    evidence_json: Dict[str, Any] = field(default_factory=dict)
    remediation_steps: str = ""
    judge_provider: str = "deterministic_local"


@dataclass
class TriageFunnelMetrics:
    """Per-scan false-positive reduction metrics powering the Phase 3 triage funnel."""

    raw_cves_matched: int = 0
    after_cpe_norm: int = 0
    after_epss_kev: int = 0
    verified_actionable: int = 0
    likely_exploitable: int = 0
    mitigated_by_edge_waf: int = 0
    likely_false_positive: int = 0
    needs_manual_review: int = 0

    def to_dict(self) -> Dict[str, Any]:
        noise_eliminated = max(0, self.raw_cves_matched - self.verified_actionable)
        reduction_pct = (
            round((noise_eliminated / self.raw_cves_matched) * 100.0, 1)
            if self.raw_cves_matched > 0
            else 0.0
        )
        return {
            "raw_cves_matched": self.raw_cves_matched,
            "after_cpe_norm": self.after_cpe_norm,
            "after_epss_kev": self.after_epss_kev,
            "verified_actionable": self.verified_actionable,
            "noise_eliminated": noise_eliminated,
            "noise_reduction_pct": reduction_pct,
            "verdict_breakdown": {
                "Likely Exploitable": self.likely_exploitable,
                "Mitigated by Edge/WAF": self.mitigated_by_edge_waf,
                "Likely False Positive": self.likely_false_positive,
                "Needs Manual Review": self.needs_manual_review,
            },
        }
