"""Organizations endpoints: register authorized scope & optional CMDB inventory."""

from __future__ import annotations

from typing import List

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import AegisRole, record_audit_log, require_roles
from app.db.session import get_db
from app.models.organization import Organization
from app.schemas.organization import OrganizationCreate, OrganizationResponse

router = APIRouter(prefix="/organizations", tags=["Organizations"])


@router.post(
    "",
    response_model=OrganizationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register an authorized target organization and optional CMDB inventory",
)
async def create_organization(
    payload: OrganizationCreate,
    actor_role: AegisRole = Depends(require_roles(AegisRole.SECURITY_ADMIN)),
    db: AsyncSession = Depends(get_db),
) -> OrganizationResponse:
    """
    Register a target organization with its authorized `allowed_scope` and optional
    `known_inventory` (CMDB baseline). All subsequent discovery scans enforce this
    scope together with the global `ALLOWED_TARGETS` guardrail.
    """
    existing = (
        await db.execute(select(Organization).where(Organization.name == payload.name))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Organization with name '{payload.name}' already exists (id={existing.id}).",
        )

    org = Organization(
        name=payload.name,
        primary_domains=payload.primary_domains,
        allowed_scope=payload.allowed_scope,
        known_inventory=payload.known_inventory,
        expected_tls_orgs=payload.expected_tls_orgs or [payload.name],
        brand_favicon_hashes=payload.brand_favicon_hashes,
    )
    db.add(org)
    await db.flush()
    await record_audit_log(
        db,
        actor_role=actor_role.value,
        action_type="SCOPE_AUTHORIZED",
        target=org.name,
        org_id=org.id,
        details_json={
            "primary_domains": org.primary_domains,
            "allowed_scope": org.allowed_scope,
            "known_inventory_count": len(org.known_inventory or []),
        },
        commit=False,
    )
    await db.commit()
    await db.refresh(org)
    return OrganizationResponse.model_validate(org)


@router.get(
    "",
    response_model=List[OrganizationResponse],
    summary="List registered organizations",
)
async def list_organizations(
    db: AsyncSession = Depends(get_db),
) -> List[OrganizationResponse]:
    rows = (
        await db.execute(select(Organization).order_by(Organization.created_at.desc()))
    ).scalars().all()
    return [OrganizationResponse.model_validate(row) for row in rows]


@router.get(
    "/{org_id}",
    response_model=OrganizationResponse,
    summary="Get organization details by ID",
)
async def get_organization(
    org_id: str,
    db: AsyncSession = Depends(get_db),
) -> OrganizationResponse:
    org = (
        await db.execute(select(Organization).where(Organization.id == org_id))
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Organization '{org_id}' not found.",
        )
    return OrganizationResponse.model_validate(org)
