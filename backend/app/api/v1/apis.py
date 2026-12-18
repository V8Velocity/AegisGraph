"""Phase 2 Organization-Wide Website & Shadow API Inventory endpoints."""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.api_inventory import APIInventory, ExposureLevel
from app.schemas.api_inventory import APIInventoryListResponse, APIInventoryResponse

router = APIRouter(prefix="/apis", tags=["API Inventory"])


@router.get(
    "",
    response_model=APIInventoryListResponse,
    summary="Query discovered APIs & Shadow APIs with full JS/CSP/OpenAPI evidence",
)
async def list_apis(
    org_id: Optional[str] = Query(default=None, description="Filter by organization UUID."),
    asset_id: Optional[str] = Query(default=None, description="Filter by parent asset UUID."),
    protocol: Optional[str] = Query(
        default=None,
        description="Filter by protocol: REST, GraphQL, SOAP, Unknown.",
    ),
    is_shadow_api: Optional[bool] = Query(
        default=None,
        description="Filter by undocumented Shadow API flag (true/false).",
    ),
    is_documented: Optional[bool] = Query(
        default=None,
        description="Filter by documented OpenAPI/Swagger status (true/false).",
    ),
    auth_mechanism: Optional[str] = Query(
        default=None,
        description="Filter by auth mechanism: OAuth2/Bearer, API Key, Session Cookie, Basic, None/Unauthenticated, Unknown.",
    ),
    exposure_level: Optional[str] = Query(
        default=None,
        description="Filter by exposure level: Public, Partner, Internal-Leaked.",
    ),
    discovery_source: Optional[str] = Query(
        default=None,
        description="Filter by discovery source: OpenAPI/Swagger, JS_AST_Bundle, CSP_Header, GraphQL_Schema, Robots_Sitemap.",
    ),
    search: Optional[str] = Query(
        default=None,
        description="Case-insensitive substring search on endpoint_url.",
    ),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> APIInventoryListResponse:
    """Return filterable discovered APIs including exact forensic code snippets and CSP headers."""
    conditions = []
    if org_id is not None:
        conditions.append(APIInventory.org_id == org_id)
    if asset_id is not None:
        conditions.append(APIInventory.asset_id == asset_id)
    if protocol is not None:
        conditions.append(APIInventory.protocol.ilike(protocol.strip()))
    if is_shadow_api is not None:
        conditions.append(APIInventory.is_shadow_api == is_shadow_api)
    if is_documented is not None:
        conditions.append(APIInventory.is_documented == is_documented)
    if auth_mechanism is not None:
        conditions.append(APIInventory.auth_mechanism.ilike(auth_mechanism.strip()))
    if exposure_level is not None:
        conditions.append(APIInventory.exposure_level.ilike(exposure_level.strip()))
    if discovery_source is not None:
        conditions.append(APIInventory.discovery_source.ilike(discovery_source.strip()))
    if search is not None and search.strip():
        conditions.append(APIInventory.endpoint_url.ilike(f"%{search.strip()}%"))

    stmt = select(APIInventory)
    if conditions:
        stmt = stmt.where(and_(*conditions))
    stmt = stmt.order_by(
        APIInventory.is_shadow_api.desc(),
        APIInventory.confidence_score.desc(),
        APIInventory.endpoint_url.asc(),
    )

    all_matching = (await db.execute(stmt)).scalars().all()
    total = len(all_matching)
    shadow_api_count = sum(1 for item in all_matching if item.is_shadow_api)
    documented_count = sum(1 for item in all_matching if item.is_documented)
    internal_leaked_count = sum(
        1 for item in all_matching if item.exposure_level == ExposureLevel.INTERNAL_LEAKED.value
    )
    page_items = all_matching[offset : offset + limit]

    return APIInventoryListResponse(
        total=total,
        shadow_api_count=shadow_api_count,
        documented_count=documented_count,
        internal_leaked_count=internal_leaked_count,
        items=[APIInventoryResponse.model_validate(item) for item in page_items],
    )


@router.get(
    "/{api_id}",
    response_model=APIInventoryResponse,
    summary="Retrieve a single API inventory entry with forensic evidence",
)
async def get_api(
    api_id: str,
    db: AsyncSession = Depends(get_db),
) -> APIInventoryResponse:
    row = (
        await db.execute(select(APIInventory).where(APIInventory.id == api_id))
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"API record '{api_id}' not found.",
        )
    return APIInventoryResponse.model_validate(row)
