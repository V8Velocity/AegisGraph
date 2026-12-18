"""Phase 4 Attack Surface Graph, Supply-Chain & What-If Breach Simulator endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.third_party import ThirdParty, VendorTier
from app.schemas.phase4 import (
    AttackGraphResponse,
    BreachSimulationRequest,
    BreachSimulationResponse,
    ThirdPartyListResponse,
    ThirdPartyResponse,
)
from app.services.graph.attack_graph import AttackGraphService

router = APIRouter(prefix="/graph", tags=["Attack Surface Graph & Supply Chain"])


@router.get(
    "/{org_id}",
    response_model=AttackGraphResponse,
    summary="Get full Attack Surface Graph (nodes, edges, stats)",
)
async def get_attack_surface_graph(
    org_id: str,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AttackGraphResponse:
    service = AttackGraphService(db, graph_backend=settings.graph_backend)
    try:
        payload = await service.get_graph_payload(org_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return AttackGraphResponse(**payload)


@router.post(
    "/{org_id}/simulate-breach",
    response_model=BreachSimulationResponse,
    summary="Run What-If Breach Simulation from any 3rd/4th-party vendor, asset, or CVE",
)
async def simulate_breach(
    org_id: str,
    payload: BreachSimulationRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> BreachSimulationResponse:
    service = AttackGraphService(db, graph_backend=settings.graph_backend)
    try:
        result = await service.simulate_breach(org_id, payload.vendor_or_node_id)
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return BreachSimulationResponse(**result)


@router.get(
    "/{org_id}/supply-chain",
    response_model=ThirdPartyListResponse,
    summary="List discovered 3rd-party and 4th-party supply-chain vendors with risk factors",
)
async def list_supply_chain_vendors(
    org_id: str,
    tier: Optional[str] = Query(default=None, description="Filter by '3rd-Party' or '4th-Party'."),
    category: Optional[str] = Query(default=None, description="Filter by vendor category."),
    min_risk: Optional[float] = Query(default=None, ge=0.0, le=100.0),
    db: AsyncSession = Depends(get_db),
) -> ThirdPartyListResponse:
    conditions = [ThirdParty.org_id == org_id]
    if tier is not None:
        conditions.append(ThirdParty.tier.ilike(tier.strip()))
    if category is not None:
        conditions.append(ThirdParty.category.ilike(category.strip()))
    if min_risk is not None:
        conditions.append(ThirdParty.risk_score >= min_risk)

    rows = (
        await db.execute(
            select(ThirdParty)
            .where(and_(*conditions))
            .order_by(ThirdParty.risk_score.desc(), ThirdParty.tier.asc(), ThirdParty.domain.asc())
        )
    ).scalars().all()

    return ThirdPartyListResponse(
        total=len(rows),
        third_party_count=sum(1 for r in rows if r.tier == VendorTier.THIRD_PARTY.value),
        fourth_party_count=sum(1 for r in rows if r.tier == VendorTier.FOURTH_PARTY.value),
        items=[ThirdPartyResponse.model_validate(r) for r in rows],
    )
