"""Phase 2 Environment Classification Summary & Exposed Non-Prod Alerting endpoints."""

from __future__ import annotations

from typing import Dict, Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.asset import Asset, AssetEnvironment
from app.schemas.environment import EnvironmentSummaryResponse, ExposedNonProdAlert

router = APIRouter(prefix="/environments", tags=["Environment Classification"])


@router.get(
    "/summary",
    response_model=EnvironmentSummaryResponse,
    summary="Get asset counts per environment and all exposed non-production alerts with evidence",
)
async def get_environments_summary(
    org_id: Optional[str] = Query(default=None, description="Optional organization UUID filter."),
    db: AsyncSession = Depends(get_db),
) -> EnvironmentSummaryResponse:
    """
    Aggregate discovered assets by lifecycle environment (`Production`, `UAT`, `QA`,
    `Development`, `Testing`, `Sandbox`, `Unknown`) and surface all publicly reachable
    non-production portals/buckets (`is_exposed_non_prod = True`) with full evidence.
    """
    stmt = select(Asset)
    if org_id is not None:
        stmt = stmt.where(Asset.org_id == org_id)
    stmt = stmt.order_by(Asset.is_exposed_non_prod.desc(), Asset.env_confidence.desc(), Asset.hostname.asc())

    assets = (await db.execute(stmt)).scalars().all()

    counts: Dict[str, int] = {env.value: 0 for env in AssetEnvironment}
    alerts = []

    for asset in assets:
        env_key = asset.environment or AssetEnvironment.UNKNOWN.value
        counts[env_key] = counts.get(env_key, 0) + 1
        if asset.is_exposed_non_prod:
            alerts.append(
                ExposedNonProdAlert(
                    asset_id=asset.id,
                    org_id=asset.org_id,
                    hostname=asset.hostname,
                    asset_type=asset.asset_type,
                    environment=env_key,
                    env_confidence=asset.env_confidence,
                    is_shadow=asset.is_shadow,
                    cdn_waf=asset.cdn_waf,
                    ip_addresses=asset.ip_addresses or [],
                    env_evidence_json=asset.env_evidence_json or [],
                )
            )

    return EnvironmentSummaryResponse(
        total_assets=len(assets),
        exposed_non_prod_count=len(alerts),
        counts_by_environment=counts,
        exposed_non_prod_alerts=alerts,
    )
