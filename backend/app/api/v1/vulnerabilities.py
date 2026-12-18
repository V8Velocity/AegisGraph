"""Phase 3 CVE Vulnerabilities & AI Triage Funnel endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, case, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.asset import Asset
from app.models.scan import Scan
from app.models.vulnerability import AIVerdict, Vulnerability
from app.schemas.tech_cve import (
    TriageFunnelResponse,
    VulnerabilityListResponse,
    VulnerabilityResponse,
)

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerabilities & AI Judge"])


@router.get(
    "/triage-funnel/{scan_id}",
    response_model=TriageFunnelResponse,
    summary="Get per-scan CVE noise-reduction funnel metrics",
)
async def get_triage_funnel(
    scan_id: str,
    db: AsyncSession = Depends(get_db),
) -> TriageFunnelResponse:
    """
    Return exact per-stage CVE triage funnel counts for a completed scan:
    `raw_cves_matched -> after_cpe_norm -> after_epss_kev -> verified_actionable`.
    """
    scan = (await db.execute(select(Scan).where(Scan.id == scan_id))).scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )

    funnel = (scan.summary_json or {}).get("triage_funnel") or {}
    raw_matched = int(funnel.get("raw_cves_matched", 0))
    after_cpe = int(funnel.get("after_cpe_norm", 0))
    after_epss_kev = int(funnel.get("after_epss_kev", 0))
    verified_actionable = int(funnel.get("verified_actionable", 0))
    noise_eliminated = int(
        funnel.get("noise_eliminated", max(0, raw_matched - verified_actionable))
    )
    reduction_pct = float(
        funnel.get(
            "noise_reduction_pct",
            round((noise_eliminated / raw_matched) * 100.0, 1) if raw_matched > 0 else 0.0,
        )
    )
    breakdown = funnel.get("verdict_breakdown") or {
        AIVerdict.LIKELY_EXPLOITABLE.value: 0,
        AIVerdict.MITIGATED_BY_EDGE_WAF.value: 0,
        AIVerdict.LIKELY_FALSE_POSITIVE.value: 0,
        AIVerdict.NEEDS_MANUAL_REVIEW.value: 0,
    }

    return TriageFunnelResponse(
        scan_id=scan.id,
        org_id=scan.org_id,
        mode=scan.mode,
        raw_cves_matched=raw_matched,
        after_cpe_norm=after_cpe,
        after_epss_kev=after_epss_kev,
        verified_actionable=verified_actionable,
        noise_eliminated=noise_eliminated,
        noise_reduction_pct=reduction_pct,
        verdict_breakdown=breakdown,
        stage_explanations=[
            {
                "stage": "raw_cves_matched",
                "count": raw_matched,
                "description": "All raw CVEs returned by banner/CPE product matching before triage.",
            },
            {
                "stage": "after_cpe_norm",
                "count": after_cpe,
                "description": "CVEs surviving CPE 2.3 normalization and platform/OS compatibility checks.",
            },
            {
                "stage": "after_epss_kev",
                "count": after_epss_kev,
                "description": "CVEs surviving Stage 1 EPSS/CISA KEV prioritization and OS-vendor backport filtering.",
            },
            {
                "stage": "verified_actionable",
                "count": verified_actionable,
                "description": "Final actionable findings (Likely Exploitable + Needs Manual Review) after Stage 2 AI Edge/WAF contextual adjudication.",
            },
        ],
    )


@router.get(
    "",
    response_model=VulnerabilityListResponse,
    summary="Query enriched CVEs with AI Judge verdicts, EPSS, and CISA KEV filters",
)
async def list_vulnerabilities(
    org_id: Optional[str] = Query(default=None, description="Filter by organization UUID."),
    asset_id: Optional[str] = Query(default=None, description="Filter by asset UUID."),
    technology_id: Optional[str] = Query(default=None, description="Filter by technology UUID."),
    ai_verdict: Optional[str] = Query(
        default=None,
        description="Filter by AI verdict: Likely Exploitable, Mitigated by Edge/WAF, Likely False Positive, Needs Manual Review.",
    ),
    is_cisa_kev: Optional[bool] = Query(
        default=None,
        description="Filter for CISA Known Exploited Vulnerabilities (true/false).",
    ),
    min_epss: Optional[float] = Query(
        default=None,
        ge=0.0,
        le=1.0,
        description="Minimum FIRST EPSS exploitation probability (0.0 to 1.0).",
    ),
    min_cvss: Optional[float] = Query(
        default=None,
        ge=0.0,
        le=10.0,
        description="Minimum CVSS base score (0.0 to 10.0).",
    ),
    cve_id: Optional[str] = Query(default=None, description="Filter by exact or partial CVE ID."),
    sort_by: str = Query(
        default="action_priority",
        description="Sort mode: 'action_priority' (verdict priority -> KEV -> EPSS) or 'epss' (highest EPSS).",
    ),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> VulnerabilityListResponse:
    """Return enriched vulnerabilities including CVSS, EPSS, KEV, AI reasoning & remediation."""
    stmt = select(Vulnerability)
    conditions = []

    if org_id is not None:
        stmt = stmt.join(Asset, Vulnerability.asset_id == Asset.id)
        conditions.append(Asset.org_id == org_id)
    if asset_id is not None:
        conditions.append(Vulnerability.asset_id == asset_id)
    if technology_id is not None:
        conditions.append(Vulnerability.technology_id == technology_id)
    if ai_verdict is not None:
        conditions.append(Vulnerability.ai_verdict.ilike(ai_verdict.strip()))
    if is_cisa_kev is not None:
        conditions.append(Vulnerability.is_cisa_kev == is_cisa_kev)
    if min_epss is not None:
        conditions.append(Vulnerability.epss_score >= min_epss)
    if min_cvss is not None:
        conditions.append(Vulnerability.cvss_score >= min_cvss)
    if cve_id is not None and cve_id.strip():
        conditions.append(Vulnerability.cve_id.ilike(f"%{cve_id.strip()}%"))

    if conditions:
        stmt = stmt.where(and_(*conditions))

    if sort_by.strip().lower() == "epss":
        stmt = stmt.order_by(
            Vulnerability.epss_score.desc(),
            Vulnerability.is_cisa_kev.desc(),
            Vulnerability.cvss_score.desc(),
            Vulnerability.cve_id.asc(),
        )
    else:
        verdict_rank = case(
            (Vulnerability.ai_verdict == AIVerdict.LIKELY_EXPLOITABLE.value, 1),
            (Vulnerability.ai_verdict == AIVerdict.NEEDS_MANUAL_REVIEW.value, 2),
            (Vulnerability.ai_verdict == AIVerdict.MITIGATED_BY_EDGE_WAF.value, 3),
            (Vulnerability.ai_verdict == AIVerdict.LIKELY_FALSE_POSITIVE.value, 4),
            else_=5,
        )
        stmt = stmt.order_by(
            verdict_rank.asc(),
            Vulnerability.is_cisa_kev.desc(),
            Vulnerability.epss_score.desc(),
            Vulnerability.cvss_score.desc(),
            Vulnerability.cve_id.asc(),
        )

    rows = (await db.execute(stmt)).scalars().all()
    total = len(rows)
    page_items = rows[offset : offset + limit]

    return VulnerabilityListResponse(
        total=total,
        cisa_kev_count=sum(1 for r in rows if r.is_cisa_kev),
        likely_exploitable_count=sum(
            1 for r in rows if r.ai_verdict == AIVerdict.LIKELY_EXPLOITABLE.value
        ),
        needs_manual_review_count=sum(
            1 for r in rows if r.ai_verdict == AIVerdict.NEEDS_MANUAL_REVIEW.value
        ),
        false_positive_count=sum(
            1 for r in rows if r.ai_verdict == AIVerdict.LIKELY_FALSE_POSITIVE.value
        ),
        mitigated_by_waf_count=sum(
            1 for r in rows if r.ai_verdict == AIVerdict.MITIGATED_BY_EDGE_WAF.value
        ),
        items=[VulnerabilityResponse.model_validate(item) for item in page_items],
    )
