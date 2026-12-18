"""Attributed External Asset Inventory endpoints with full evidence payloads."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.asset import Asset
from app.schemas.asset import AssetListResponse, AssetResponse

router = APIRouter(prefix="/assets", tags=["External Assets"])


@router.get(
    "",
    response_model=AssetListResponse,
    summary="Query attributed external assets with filtering and full evidence payloads",
)
async def list_assets(
    org_id: Optional[str] = Query(default=None, description="Filter by organization UUID."),
    is_shadow: Optional[bool] = Query(
        default=None, description="Filter by Shadow Asset status (true/false)."
    ),
    min_confidence: Optional[float] = Query(
        default=None,
        ge=0.0,
        le=1.0,
        description="Minimum attribution_confidence score (0.0 to 1.0).",
    ),
    asset_type: Optional[str] = Query(
        default=None,
        description="Filter by asset_type: domain, subdomain, ip, portal, bucket.",
    ),
    environment: Optional[str] = Query(
        default=None,
        description="Filter by classified lifecycle environment (Production, UAT, QA, Development, Testing, Sandbox, Unknown).",
    ),
    is_exposed_non_prod: Optional[bool] = Query(
        default=None,
        description="Filter by exposed non-production status (true/false).",
    ),
    search: Optional[str] = Query(
        default=None, description="Case-insensitive substring search on hostname."
    ),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> AssetListResponse:
    """Return filterable discovered assets including full attribution signals and evidence_json."""
    conditions = []
    if org_id is not None:
        conditions.append(Asset.org_id == org_id)
    if is_shadow is not None:
        conditions.append(Asset.is_shadow == is_shadow)
    if min_confidence is not None:
        conditions.append(Asset.attribution_confidence >= min_confidence)
    if asset_type is not None:
        conditions.append(Asset.asset_type == asset_type.strip().lower())
    if environment is not None:
        conditions.append(Asset.environment.ilike(environment.strip()))
    if is_exposed_non_prod is not None:
        conditions.append(Asset.is_exposed_non_prod == is_exposed_non_prod)
    if search is not None and search.strip():
        conditions.append(Asset.hostname.ilike(f"%{search.strip().lower()}%"))

    stmt = select(Asset)
    if conditions:
        stmt = stmt.where(and_(*conditions))
    stmt = stmt.order_by(Asset.is_shadow.desc(), Asset.attribution_confidence.desc(), Asset.hostname.asc())

    all_matching = (await db.execute(stmt)).scalars().all()
    total = len(all_matching)
    shadow_count = sum(1 for a in all_matching if a.is_shadow)
    page_items = all_matching[offset : offset + limit]

    return AssetListResponse(
        total=total,
        shadow_count=shadow_count,
        items=[AssetResponse.model_validate(item) for item in page_items],
    )


@router.get(
    "/{asset_id}",
    response_model=AssetResponse,
    summary="Retrieve a single attributed asset with full evidence provenance",
)
async def get_asset(
    asset_id: str,
    db: AsyncSession = Depends(get_db),
) -> AssetResponse:
    asset = (
        await db.execute(select(Asset).where(Asset.id == asset_id))
    ).scalar_one_or_none()
    if asset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Asset '{asset_id}' not found.",
        )
    return AssetResponse.model_validate(asset)
