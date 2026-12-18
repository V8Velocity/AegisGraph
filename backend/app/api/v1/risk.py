"""Phase 4 B-RISC Banking Risk Prioritization endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.schemas.phase4 import PrioritizedRiskListResponse
from app.services.risk.brisc_scorer import BRISCScorer

router = APIRouter(prefix="/risk", tags=["B-RISC Risk Prioritization"])


@router.get(
    "/prioritized",
    response_model=PrioritizedRiskListResponse,
    summary="Get top banking risks prioritized by transparent 5-factor B-RISC score",
)
async def get_prioritized_risks(
    org_id: Optional[str] = Query(default=None, description="Filter by organization UUID."),
    risk_type: Optional[str] = Query(
        default=None,
        description="Filter by risk_type: vulnerability, exposed_non_prod, shadow_asset, shadow_api, supply_chain.",
    ),
    min_score: float = Query(default=0.0, ge=0.0, le=100.0),
    include_false_positives: bool = Query(
        default=False,
        description="Set true to include AI-dismissed Likely False Positive CVEs.",
    ),
    limit: int = Query(default=50, ge=1, le=200),
    db: AsyncSession = Depends(get_db),
) -> PrioritizedRiskListResponse:
    scorer = BRISCScorer(db)
    payload = await scorer.get_prioritized_risks(
        org_id=org_id,
        risk_type=risk_type,
        min_score=min_score,
        include_false_positives=include_false_positives,
        limit=limit,
    )
    return PrioritizedRiskListResponse(**payload)
