"""Phase 6 One-Click Banking Sandbox Demo Bootstrap endpoint (2-Scan Chronological Drift)."""

from __future__ import annotations

from typing import Any, Dict

from fastapi import APIRouter, Depends, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.guardrails import ScanMode
from app.db.session import get_db
from app.fixtures.au_sandbox_demo import SANDBOX_ORGANIZATION_SPEC
from app.models.api_inventory import APIInventory
from app.models.asset import Asset
from app.models.asset_snapshot import AssetSnapshot
from app.models.dependency_edge import DependencyEdge
from app.models.drift_event import DriftEvent
from app.models.organization import Organization
from app.models.scan import Scan
from app.models.technology import Technology
from app.models.third_party import ThirdParty
from app.models.vulnerability import Vulnerability
from app.schemas.organization import OrganizationResponse
from app.schemas.scan import ScanResponse
from app.services.discovery.orchestrator import DiscoveryOrchestrator

router = APIRouter(prefix="/demo", tags=["Hackathon Demo Sandbox"])


async def _reset_organization_telemetry(db: AsyncSession, org_id: str) -> None:
    """
    Cleanly delete all existing scans, snapshots, assets, APIs, technologies,
    vulnerabilities, third-party vendors, graph edges, and drift events for
    the demo organization so every demo bootstrap produces deterministic counts.
    """
    asset_ids_subq = select(Asset.id).where(Asset.org_id == org_id)
    scan_ids_subq = select(Scan.id).where(Scan.org_id == org_id)

    await db.execute(delete(DriftEvent).where(DriftEvent.org_id == org_id))
    await db.execute(delete(DependencyEdge).where(DependencyEdge.org_id == org_id))
    await db.execute(delete(AssetSnapshot).where(AssetSnapshot.scan_id.in_(scan_ids_subq)))
    await db.execute(delete(AssetSnapshot).where(AssetSnapshot.asset_id.in_(asset_ids_subq)))
    await db.execute(delete(Vulnerability).where(Vulnerability.asset_id.in_(asset_ids_subq)))
    await db.execute(delete(Technology).where(Technology.asset_id.in_(asset_ids_subq)))
    await db.execute(delete(APIInventory).where(APIInventory.org_id == org_id))
    await db.execute(delete(ThirdParty).where(ThirdParty.org_id == org_id))
    await db.execute(delete(Asset).where(Asset.org_id == org_id))
    await db.execute(delete(Scan).where(Scan.org_id == org_id))
    await db.commit()


@router.post(
    "/bootstrap-sandbox",
    status_code=status.HTTP_201_CREATED,
    summary="Load the 18+ asset Authorized Banking Sandbox with 2 chronological scans (Day 1 Baseline + Day 2 Drift)",
)
async def bootstrap_banking_sandbox(
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> Dict[str, Any]:
    """
    Cleanly resets and seeds the strictly fictionalized Authorized Banking Sandbox
    (`demo-bank.sandbox.local`) with two sequential offline `snapshot_replay` scans:
      - Scan #1: Day 1 Baseline (18 assets, 3 shadow assets, 2 exposed non-prod)
      - Scan #2: Day 2 Drift (adds newly exposed `uat-cards`, 11-day expiring TLS cert,
        weakened CSP + newly injected 3rd-party script without SRI, new Shadow GraphQL API,
        and nginx tech version drift).

    Deletes any previous demo-org scans, assets, APIs, vulnerabilities, third-parties,
    and drift events first so repeated clicks always produce deterministic clean counts.
    """
    spec = SANDBOX_ORGANIZATION_SPEC
    org = (
        await db.execute(select(Organization).where(Organization.name == spec["name"]))
    ).scalar_one_or_none()

    if org is None:
        org = Organization(
            name=spec["name"],
            primary_domains=spec["primary_domains"],
            allowed_scope=spec["allowed_scope"],
            known_inventory=spec["known_inventory"],
            expected_tls_orgs=spec["expected_tls_orgs"],
            brand_favicon_hashes=spec["brand_favicon_hashes"],
        )
        db.add(org)
        await db.commit()
        await db.refresh(org)
    else:
        org.primary_domains = list(spec["primary_domains"])
        org.allowed_scope = list(spec["allowed_scope"])
        org.known_inventory = list(spec["known_inventory"])
        org.expected_tls_orgs = list(spec["expected_tls_orgs"])
        org.brand_favicon_hashes = list(spec["brand_favicon_hashes"])
        await db.commit()
        await _reset_organization_telemetry(db, org.id)
        await db.refresh(org)

    orchestrator = DiscoveryOrchestrator(db, settings=settings)

    # Scan #1 — Day 1 Baseline
    baseline_scan = await orchestrator.run_scan(
        org,
        mode=ScanMode.SNAPSHOT_REPLAY,
        target_domains=org.primary_domains,
        snapshot_variant="day1_baseline",
    )

    # Scan #2 — Day 2 Drift (automatically diffs against Scan #1!)
    drift_scan = await orchestrator.run_scan(
        org,
        mode=ScanMode.SNAPSHOT_REPLAY,
        target_domains=org.primary_domains,
        snapshot_variant="day2_drift",
    )

    return {
        "status": "ready",
        "disclaimer": (
            "Strictly fictionalized authorized banking sandbox (demo-bank.sandbox.local). "
            "Zero unauthorized external infrastructure was contacted."
        ),
        "organization": OrganizationResponse.model_validate(org).model_dump(mode="json"),
        "baseline_scan": ScanResponse.model_validate(baseline_scan).model_dump(mode="json"),
        "drift_scan": ScanResponse.model_validate(drift_scan).model_dump(mode="json"),
        "highlights": {
            "total_assets_day2": drift_scan.summary_json.get("total_assets_discovered"),
            "shadow_assets_detected": drift_scan.summary_json.get("shadow_assets_detected"),
            "exposed_non_prod_count": drift_scan.summary_json.get("exposed_non_prod_count"),
            "total_apis_discovered": drift_scan.summary_json.get("total_apis_discovered"),
            "shadow_apis_detected": drift_scan.summary_json.get("shadow_apis_detected"),
            "third_party_vendors": drift_scan.summary_json.get("third_party_vendors_count"),
            "fourth_party_vendors": drift_scan.summary_json.get("fourth_party_vendors_count"),
            "drift_events_detected": drift_scan.summary_json.get("drift_events_detected"),
            "triage_funnel": drift_scan.summary_json.get("triage_funnel"),
        },
    }
