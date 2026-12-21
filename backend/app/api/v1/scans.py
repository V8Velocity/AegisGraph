"""Passive Discovery Scan endpoints with strict TargetAllowlist enforcement."""

from __future__ import annotations

from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.guardrails import PassivePolicyViolationError, TargetNotAllowedError
from app.core.rbac import AegisRole, record_audit_log, require_roles
from app.db.session import get_db
from app.models.organization import Organization
from app.models.scan import Scan
from app.schemas.scan import ScanResponse, ScanStartRequest
from app.services.discovery.orchestrator import DiscoveryOrchestrator

router = APIRouter(prefix="/scans", tags=["Discovery Scans"])


@router.get(
    "",
    response_model=List[ScanResponse],
    summary="List recent discovery scans (optionally filtered by organization)",
)
async def list_scans(
    org_id: Optional[str] = Query(default=None, description="Filter scans by organization UUID."),
    limit: int = Query(default=20, ge=1, le=100),
    db: AsyncSession = Depends(get_db),
) -> List[ScanResponse]:
    stmt = select(Scan)
    if org_id is not None:
        stmt = stmt.where(Scan.org_id == org_id)
    stmt = stmt.order_by(Scan.started_at.desc()).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [ScanResponse.model_validate(row) for row in rows]


@router.post(
    "/start",
    response_model=ScanResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Trigger a guardrail-enforced passive discovery scan",
)
async def start_scan(
    payload: ScanStartRequest,
    actor_role: AegisRole = Depends(require_roles(AegisRole.SECURITY_ADMIN)),
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> ScanResponse:
    """
    Start a passive external discovery scan (`live_passive` or `snapshot_replay`).
    Every requested target domain is validated against BOTH the organization's
    `allowed_scope` and the global `ALLOWED_TARGETS` banking guardrail before
    any outbound lookup occurs. Unauthorized targets return HTTP 403 Forbidden.
    """
    org = (
        await db.execute(select(Organization).where(Organization.id == payload.org_id))
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Organization '{payload.org_id}' not found.",
        )

    orchestrator = DiscoveryOrchestrator(db, settings=settings)
    try:
        scan = await orchestrator.run_scan(
            org,
            mode=payload.mode,
            target_domains=payload.target_domains,
            snapshot_variant=payload.snapshot_variant,
        )
    except TargetNotAllowedError as exc:
        await record_audit_log(
            db,
            actor_role=actor_role.value,
            action_type="ALLOWLIST_BLOCKED",
            target=exc.target,
            org_id=org.id,
            details_json={
                "reason": exc.reason,
                "allowed_scope": exc.allowed_scope,
            },
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "TARGET_NOT_ALLOWED",
                "target": exc.target,
                "reason": exc.reason,
                "allowed_scope": exc.allowed_scope,
            },
        ) from exc
    except PassivePolicyViolationError as exc:
        await record_audit_log(
            db,
            actor_role=actor_role.value,
            action_type="PASSIVE_POLICY_BLOCKED",
            target=exc.action,
            org_id=org.id,
            details_json={"reason": exc.reason},
            commit=True,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "error": "PASSIVE_POLICY_VIOLATION",
                "action": exc.action,
                "reason": exc.reason,
            },
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=str(exc),
        ) from exc

    await record_audit_log(
        db,
        actor_role=actor_role.value,
        action_type="SCAN_TRIGGERED",
        target=f"scan:{scan.id[:8]} ({org.name})",
        org_id=org.id,
        details_json={
            "scan_id": scan.id,
            "mode": payload.mode.value if hasattr(payload.mode, "value") else str(payload.mode),
            "target_domains": payload.target_domains or org.primary_domains,
            "assets_discovered": (scan.summary_json or {}).get("total_assets_discovered", 0),
        },
        commit=True,
    )

    return ScanResponse.model_validate(scan)


@router.get(
    "/{scan_id}",
    response_model=ScanResponse,
    summary="Get discovery scan status and summary",
)
async def get_scan(
    scan_id: str,
    db: AsyncSession = Depends(get_db),
) -> ScanResponse:
    scan = (
        await db.execute(select(Scan).where(Scan.id == scan_id))
    ).scalar_one_or_none()
    if scan is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Scan '{scan_id}' not found.",
        )
    return ScanResponse.model_validate(scan)
