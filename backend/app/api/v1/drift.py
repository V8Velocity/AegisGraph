"""Phase 4 Continuous Monitoring & 'What Changed Today' Drift Timeline endpoints."""

from __future__ import annotations

from typing import Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import and_, case, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.db.session import get_db
from app.models.drift_event import DriftEvent
from app.models.scan import Scan, ScanStatus
from app.schemas.phase4 import (
    DriftEventResponse,
    DriftTimelineResponse,
    ManualDriftDiffRequest,
)
from app.services.monitoring.drift_engine import DriftEngine

router = APIRouter(prefix="/drift", tags=["Continuous Drift Monitoring"])


@router.get(
    "/{org_id}",
    response_model=DriftTimelineResponse,
    summary="Get 'What Changed Today' continuous monitoring drift timeline",
)
async def get_drift_timeline(
    org_id: str,
    event_type: Optional[str] = Query(
        default=None,
        description="Filter by event_type (NEW_SHADOW_ASSET, EXPOSED_NON_PROD, NEW_API, TECH_VERSION_DRIFT, NEW_CVE, CERT_EXPIRING, NEW_THIRD_PARTY, CSP_WEAKENED).",
    ),
    severity: Optional[str] = Query(
        default=None,
        description="Filter by severity: Critical, High, Medium, Low, Info.",
    ),
    scan_id: Optional[str] = Query(
        default=None,
        description="Filter events detected during a specific current_scan_id.",
    ),
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    db: AsyncSession = Depends(get_db),
) -> DriftTimelineResponse:
    conditions = [DriftEvent.org_id == org_id]
    if event_type is not None:
        conditions.append(DriftEvent.event_type.ilike(event_type.strip()))
    if severity is not None:
        conditions.append(DriftEvent.severity.ilike(severity.strip()))
    if scan_id is not None:
        conditions.append(DriftEvent.current_scan_id == scan_id)

    severity_rank = case(
        (DriftEvent.severity == "Critical", 1),
        (DriftEvent.severity == "High", 2),
        (DriftEvent.severity == "Medium", 3),
        (DriftEvent.severity == "Low", 4),
        (DriftEvent.severity == "Info", 5),
        else_=6,
    )

    rows = (
        await db.execute(
            select(DriftEvent)
            .where(and_(*conditions))
            .order_by(
                severity_rank.asc(),
                DriftEvent.detected_at.desc(),
                DriftEvent.event_type.asc(),
            )
        )
    ).scalars().all()

    counts_type: Dict[str, int] = {}
    counts_sev: Dict[str, int] = {}
    for row in rows:
        counts_type[row.event_type] = counts_type.get(row.event_type, 0) + 1
        counts_sev[row.severity] = counts_sev.get(row.severity, 0) + 1

    page = rows[offset : offset + limit]
    return DriftTimelineResponse(
        org_id=org_id,
        total=len(rows),
        counts_by_type=counts_type,
        counts_by_severity=counts_sev,
        items=[DriftEventResponse.model_validate(item) for item in page],
    )


@router.post(
    "/{org_id}/diff",
    response_model=DriftTimelineResponse,
    summary="Manually trigger scan-over-scan drift comparison between two scans",
)
async def trigger_manual_drift_diff(
    org_id: str,
    payload: Optional[ManualDriftDiffRequest] = None,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DriftTimelineResponse:
    req = payload or ManualDriftDiffRequest()
    current_scan_id = req.current_scan_id
    previous_scan_id = req.previous_scan_id

    if current_scan_id is None:
        recent_scans = (
            await db.execute(
                select(Scan)
                .where(Scan.org_id == org_id, Scan.status == ScanStatus.COMPLETED.value)
                .order_by(Scan.started_at.desc())
                .limit(2)
            )
        ).scalars().all()
        if not recent_scans:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"No completed scans found for organization '{org_id}'.",
            )
        current_scan_id = recent_scans[0].id
        if previous_scan_id is None and len(recent_scans) >= 2:
            previous_scan_id = recent_scans[1].id

    engine = DriftEngine(db, cert_warning_days=settings.cert_expiry_warning_days)
    try:
        _, events = await engine.detect_and_store_drift(
            org_id=org_id,
            current_scan_id=current_scan_id,
            previous_scan_id=previous_scan_id,
        )
        await db.commit()
    except LookupError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    sev_order = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}
    sorted_events = sorted(
        events,
        key=lambda ev: (
            sev_order.get(ev.severity, 6),
            -(ev.detected_at.timestamp() if ev.detected_at else 0.0),
            ev.event_type,
        ),
    )

    counts_type: Dict[str, int] = {}
    counts_sev: Dict[str, int] = {}
    for ev in sorted_events:
        counts_type[ev.event_type] = counts_type.get(ev.event_type, 0) + 1
        counts_sev[ev.severity] = counts_sev.get(ev.severity, 0) + 1

    return DriftTimelineResponse(
        org_id=org_id,
        total=len(sorted_events),
        counts_by_type=counts_type,
        counts_by_severity=counts_sev,
        items=[DriftEventResponse.model_validate(item) for item in sorted_events],
    )
