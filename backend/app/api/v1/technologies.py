"""Phase 3 Technology Inventory & Version Drift endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.asset import Asset
from app.models.technology import Technology
from app.schemas.tech_cve import TechnologyListResponse, TechnologyResponse

router = APIRouter(prefix="/technologies", tags=["Technology Inventory"])


@router.get(
    "",
    response_model=TechnologyListResponse,
    summary="List fingerprinted technologies with CPE 2.3 and version-drift filter",
)
async def list_technologies(
    org_id: Optional[str] = Query(default=None, description="Filter by organization UUID."),
    asset_id: Optional[str] = Query(default=None, description="Filter by asset UUID."),
    category: Optional[str] = Query(
        default=None,
        description="Filter by category: Web Server, Framework, CMS, Database, OS, Language, Cloud/CDN.",
    ),
    product_name: Optional[str] = Query(
        default=None,
        description="Case-insensitive substring match on product_name.",
    ),
    version_changed: Optional[bool] = Query(
        default=None,
        description="Filter for technologies whose version changed since the previous scan.",
    ),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> TechnologyListResponse:
    """Return normalized technologies, CPE 2.3 identifiers, evidence, and version drift status."""
    stmt = select(Technology)
    conditions = []

    if org_id is not None:
        stmt = stmt.join(Asset, Technology.asset_id == Asset.id)
        conditions.append(Asset.org_id == org_id)
    if asset_id is not None:
        conditions.append(Technology.asset_id == asset_id)
    if category is not None:
        conditions.append(Technology.category.ilike(category.strip()))
    if product_name is not None and product_name.strip():
        conditions.append(Technology.product_name.ilike(f"%{product_name.strip()}%"))
    if version_changed is not None:
        conditions.append(Technology.version_changed == version_changed)

    if conditions:
        stmt = stmt.where(and_(*conditions))
    stmt = stmt.order_by(
        Technology.version_changed.desc(),
        Technology.confidence_score.desc(),
        Technology.product_name.asc(),
    )

    rows = (await db.execute(stmt)).scalars().all()
    total = len(rows)
    changed_count = sum(1 for r in rows if r.version_changed)
    page_items = rows[offset : offset + limit]

    return TechnologyListResponse(
        total=total,
        version_changed_count=changed_count,
        items=[TechnologyResponse.model_validate(item) for item in page_items],
    )
