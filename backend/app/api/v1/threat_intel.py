"""Phase 7 API endpoints: Lawful Threat Intelligence Leads & OSS Components (Workstreams D/E/F)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import AegisRole, record_audit_log, require_roles
from app.db.session import get_db
from app.models.asset import Asset
from app.models.oss_component import OSSComponent
from app.models.third_party import ThirdParty
from app.models.threat_intel import ThreatIntelLead, VerificationStatus
from app.schemas.threat_intel import (
    OSSComponentListResponse,
    OSSComponentResponse,
    ThreatIntelLeadResponse,
    ThreatIntelListResponse,
    ThreatIntelStatusUpdateRequest,
)

router = APIRouter(tags=["Threat Intelligence & OSS Advisories"])

_SEVERITY_ORDER = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}
_LICENSE_RISK_ORDER = {"High": 1, "Medium": 2, "Low": 3}


async def _serialize_lead(
    db: AsyncSession,
    lead: ThreatIntelLead,
    asset_map: Optional[Dict[str, Asset]] = None,
    vendor_map: Optional[Dict[str, ThirdParty]] = None,
) -> ThreatIntelLeadResponse:
    asset: Optional[Asset] = None
    vendor: Optional[ThirdParty] = None

    if lead.asset_id:
        if asset_map is not None:
            asset = asset_map.get(lead.asset_id)
        else:
            asset = (
                await db.execute(select(Asset).where(Asset.id == lead.asset_id))
            ).scalar_one_or_none()

    if lead.vendor_id:
        if vendor_map is not None:
            vendor = vendor_map.get(lead.vendor_id)
        else:
            vendor = (
                await db.execute(select(ThirdParty).where(ThirdParty.id == lead.vendor_id))
            ).scalar_one_or_none()

    return ThreatIntelLeadResponse(
        id=lead.id,
        org_id=lead.org_id,
        asset_id=lead.asset_id,
        asset_hostname=asset.hostname if asset else None,
        vendor_id=lead.vendor_id,
        vendor_name=vendor.vendor_name if vendor else None,
        vendor_domain=vendor.domain if vendor else None,
        category=lead.category,
        indicator_value=lead.indicator_value,
        title=lead.title,
        severity=lead.severity,
        verification_status=lead.verification_status,
        source_name=lead.source_name,
        source_reliability=lead.source_reliability,
        observed_at=lead.observed_at,
        confidence_score=lead.confidence_score,
        safe_excerpt=lead.safe_excerpt,
        evidence_json=lead.evidence_json or {},
        recommended_action=lead.recommended_action,
        analyst_rationale=lead.analyst_rationale,
        reviewed_at=lead.reviewed_at,
        created_at=lead.created_at,
        updated_at=lead.updated_at,
    )


@router.get(
    "/threat-intel",
    response_model=ThreatIntelListResponse,
    summary="List lawful threat-intelligence, leak-mention, IOC & vendor advisory leads",
)
async def list_threat_intel_leads(
    org_id: Optional[str] = Query(default=None),
    category: Optional[str] = Query(default=None),
    verification_status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> ThreatIntelListResponse:
    """
    Returns lawful threat-intelligence leads filtered by organization, category,
    verification status (`UNCORROBORATED_LEAD`, `ANALYST_CONFIRMED`, `DISMISSED`),
    and severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`).
    """
    stmt = select(ThreatIntelLead)
    if org_id:
        stmt = stmt.where(ThreatIntelLead.org_id == org_id)
    if category:
        stmt = stmt.where(ThreatIntelLead.category == category.strip().upper())
    if verification_status:
        stmt = stmt.where(
            ThreatIntelLead.verification_status == verification_status.strip().upper()
        )
    if severity:
        stmt = stmt.where(ThreatIntelLead.severity == severity.strip().upper())

    rows = (await db.execute(stmt)).scalars().all()

    if search and search.strip():
        q = search.strip().lower()
        rows = [
            r
            for r in rows
            if q in r.title.lower()
            or q in r.indicator_value.lower()
            or q in r.source_name.lower()
            or q in r.safe_excerpt.lower()
        ]

    # Sort by severity (CRITICAL -> LOW), then status (uncorroborated/confirmed before dismissed), then freshest observed_at
    status_rank = {
        VerificationStatus.ANALYST_CONFIRMED.value: 1,
        VerificationStatus.UNCORROBORATED_LEAD.value: 2,
        VerificationStatus.DISMISSED.value: 3,
    }
    rows.sort(
        key=lambda r: (
            status_rank.get(r.verification_status, 4),
            _SEVERITY_ORDER.get(r.severity.upper(), 5),
            -(r.observed_at.timestamp() if r.observed_at else 0.0),
            r.title,
        )
    )

    asset_ids = {r.asset_id for r in rows if r.asset_id}
    vendor_ids = {r.vendor_id for r in rows if r.vendor_id}

    asset_map: Dict[str, Asset] = {}
    if asset_ids:
        assets = (await db.execute(select(Asset).where(Asset.id.in_(asset_ids)))).scalars().all()
        asset_map = {a.id: a for a in assets}

    vendor_map: Dict[str, ThirdParty] = {}
    if vendor_ids:
        vendors = (
            await db.execute(select(ThirdParty).where(ThirdParty.id.in_(vendor_ids)))
        ).scalars().all()
        vendor_map = {v.id: v for v in vendors}

    counts_by_category: Dict[str, int] = {}
    counts_by_severity: Dict[str, int] = {}
    uncorroborated = 0
    confirmed = 0
    dismissed = 0

    for r in rows:
        counts_by_category[r.category] = counts_by_category.get(r.category, 0) + 1
        counts_by_severity[r.severity] = counts_by_severity.get(r.severity, 0) + 1
        if r.verification_status == VerificationStatus.UNCORROBORATED_LEAD.value:
            uncorroborated += 1
        elif r.verification_status == VerificationStatus.ANALYST_CONFIRMED.value:
            confirmed += 1
        elif r.verification_status == VerificationStatus.DISMISSED.value:
            dismissed += 1

    serialized: List[ThreatIntelLeadResponse] = [
        await _serialize_lead(db, r, asset_map=asset_map, vendor_map=vendor_map)
        for r in rows[:limit]
    ]

    return ThreatIntelListResponse(
        total=len(rows),
        uncorroborated_count=uncorroborated,
        confirmed_count=confirmed,
        dismissed_count=dismissed,
        counts_by_category=counts_by_category,
        counts_by_severity=counts_by_severity,
        items=serialized,
    )


@router.patch(
    "/threat-intel/{lead_id}/status",
    response_model=ThreatIntelLeadResponse,
    summary="Analyst verification workflow: confirm or dismiss a threat-intelligence lead",
)
async def update_threat_intel_status(
    lead_id: str,
    payload: ThreatIntelStatusUpdateRequest,
    actor_role: AegisRole = Depends(
        require_roles(AegisRole.SOC_ANALYST, AegisRole.SECURITY_ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
) -> ThreatIntelLeadResponse:
    """
    Updates a lead's `verification_status` (`ANALYST_CONFIRMED`, `DISMISSED`, or
    `UNCORROBORATED_LEAD`) along with an optional analyst rationale and audit timestamp.
    Confirmed leads transparently elevate B-RISC risk prioritization.
    """
    lead = (
        await db.execute(select(ThreatIntelLead).where(ThreatIntelLead.id == lead_id))
    ).scalar_one_or_none()
    if lead is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Threat intelligence lead '{lead_id}' not found.",
        )

    previous_status = lead.verification_status
    now = datetime.now(timezone.utc)
    lead.verification_status = payload.verification_status
    if payload.rationale is not None:
        lead.analyst_rationale = payload.rationale.strip() or None
    lead.reviewed_at = (
        None
        if payload.verification_status == VerificationStatus.UNCORROBORATED_LEAD.value
        else now
    )
    lead.updated_at = now

    await record_audit_log(
        db,
        actor_role=actor_role.value,
        action_type="LEAD_STATUS_UPDATED",
        target=lead.indicator_value,
        org_id=lead.org_id,
        details_json={
            "lead_id": lead.id,
            "previous_status": previous_status,
            "new_status": lead.verification_status,
            "rationale": lead.analyst_rationale,
        },
        commit=False,
    )

    await db.commit()
    await db.refresh(lead)
    return await _serialize_lead(db, lead)


@router.get(
    "/oss-components",
    response_model=OSSComponentListResponse,
    summary="List passively discovered open-source dependencies, versions & license risks",
)
async def list_oss_components(
    org_id: Optional[str] = Query(default=None),
    license_risk: Optional[str] = Query(default=None),
    is_outdated: Optional[bool] = Query(default=None),
    is_malicious_flagged: Optional[bool] = Query(default=None),
    ecosystem: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> OSSComponentListResponse:
    """
    Returns passively detected OSS packages/libraries with version freshness,
    SPDX license risk (`Low`, `Medium`, `High`), malicious-package flags, and linked CVEs.
    """
    stmt = select(OSSComponent)
    if org_id:
        stmt = stmt.where(OSSComponent.org_id == org_id)
    if license_risk:
        stmt = stmt.where(OSSComponent.license_risk == license_risk.strip().capitalize())
    if is_outdated is not None:
        stmt = stmt.where(OSSComponent.is_outdated.is_(is_outdated))
    if is_malicious_flagged is not None:
        stmt = stmt.where(OSSComponent.is_malicious_flagged.is_(is_malicious_flagged))
    if ecosystem:
        stmt = stmt.where(OSSComponent.ecosystem == ecosystem.strip().lower())

    rows = (await db.execute(stmt)).scalars().all()

    asset_ids = {r.asset_id for r in rows if r.asset_id}
    asset_map: Dict[str, Asset] = {}
    if asset_ids:
        assets = (await db.execute(select(Asset).where(Asset.id.in_(asset_ids)))).scalars().all()
        asset_map = {a.id: a for a in assets}

    if search and search.strip():
        q = search.strip().lower()
        rows = [
            r
            for r in rows
            if q in r.package_name.lower()
            or q in (r.version or "").lower()
            or q in r.license_type.lower()
            or q in (asset_map.get(r.asset_id).hostname.lower() if asset_map.get(r.asset_id) else "")
        ]

    # Sort malicious first, then High license risk, then outdated, then CVE count desc
    rows.sort(
        key=lambda r: (
            0 if r.is_malicious_flagged else 1,
            _LICENSE_RISK_ORDER.get(r.license_risk, 4),
            0 if r.is_outdated else 1,
            -len(r.linked_cves_json or []),
            r.package_name.lower(),
        )
    )

    counts_by_license_risk: Dict[str, int] = {}
    counts_by_ecosystem: Dict[str, int] = {}
    outdated_count = 0
    high_license_risk_count = 0
    malicious_flagged_count = 0

    for r in rows:
        counts_by_license_risk[r.license_risk] = counts_by_license_risk.get(r.license_risk, 0) + 1
        counts_by_ecosystem[r.ecosystem] = counts_by_ecosystem.get(r.ecosystem, 0) + 1
        if r.is_outdated:
            outdated_count += 1
        if r.license_risk == "High":
            high_license_risk_count += 1
        if r.is_malicious_flagged:
            malicious_flagged_count += 1

    items: List[OSSComponentResponse] = []
    for r in rows[:limit]:
        asset = asset_map.get(r.asset_id)
        items.append(
            OSSComponentResponse(
                id=r.id,
                org_id=r.org_id,
                asset_id=r.asset_id,
                asset_hostname=asset.hostname if asset else None,
                asset_environment=asset.environment if asset else None,
                package_name=r.package_name,
                version=r.version,
                ecosystem=r.ecosystem,
                license_type=r.license_type,
                license_risk=r.license_risk,
                is_outdated=r.is_outdated,
                is_malicious_flagged=r.is_malicious_flagged,
                linked_cves_json=r.linked_cves_json or [],
                evidence_json=r.evidence_json or {},
                first_seen=r.first_seen,
                last_seen=r.last_seen,
            )
        )

    return OSSComponentListResponse(
        total=len(rows),
        outdated_count=outdated_count,
        high_license_risk_count=high_license_risk_count,
        malicious_flagged_count=malicious_flagged_count,
        counts_by_license_risk=counts_by_license_risk,
        counts_by_ecosystem=counts_by_ecosystem,
        items=items,
    )
