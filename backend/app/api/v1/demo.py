"""Phase 6 One-Click Banking Sandbox Demo Bootstrap endpoint (2-Scan Chronological Drift)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, status
from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.guardrails import ScanMode
from app.core.rbac import AegisRole, record_audit_log, require_roles
from app.db.session import get_db
from app.fixtures.au_sandbox_demo import SANDBOX_ORGANIZATION_SPEC
from app.models.api_inventory import APIInventory
from app.models.asset import Asset
from app.models.asset_snapshot import AssetSnapshot
from app.models.dependency_edge import DependencyEdge
from app.models.drift_event import DriftEvent
from app.models.operations import (
    AuditLog,
    FindingType,
    OwnerTeam,
    RemediationTicket,
    TicketStatus,
)
from app.models.organization import Organization
from app.models.oss_component import OSSComponent
from app.models.scan import Scan
from app.models.technology import Technology
from app.models.third_party import ThirdParty
from app.models.threat_intel import ThreatIntelLead
from app.models.vulnerability import Vulnerability
from app.schemas.organization import OrganizationResponse
from app.schemas.scan import ScanResponse
from app.services.discovery.orchestrator import DiscoveryOrchestrator

router = APIRouter(prefix="/demo", tags=["Hackathon Demo Sandbox"])


async def _reset_organization_telemetry(db: AsyncSession, org_id: str) -> None:
    """
    Cleanly delete all existing scans, snapshots, assets, APIs, technologies,
    vulnerabilities, third-party vendors, graph edges, drift events, tickets,
    and org-scoped audit logs so every demo bootstrap produces deterministic counts.
    """
    asset_ids_subq = select(Asset.id).where(Asset.org_id == org_id)
    scan_ids_subq = select(Scan.id).where(Scan.org_id == org_id)

    await db.execute(delete(RemediationTicket).where(RemediationTicket.org_id == org_id))
    await db.execute(delete(AuditLog).where(AuditLog.org_id == org_id))
    await db.execute(delete(ThreatIntelLead).where(ThreatIntelLead.org_id == org_id))
    await db.execute(delete(OSSComponent).where(OSSComponent.org_id == org_id))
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


async def _seed_demo_operations(
    db: AsyncSession,
    org: Organization,
    baseline_scan: Scan,
    drift_scan: Scan,
    actor_role: AegisRole,
) -> Dict[str, int]:
    """Seed realistic remediation tickets and immutable governance audit entries for the demo org."""
    now = datetime.now(timezone.utc)

    # Locate real seeded records to link tickets cleanly
    high_risk_vendor = (
        await db.execute(
            select(ThirdParty)
            .where(ThirdParty.org_id == org.id)
            .order_by(ThirdParty.risk_score.desc())
        )
    ).scalars().first()

    exposed_drift = (
        await db.execute(
            select(DriftEvent)
            .where(DriftEvent.org_id == org.id, DriftEvent.event_type == "EXPOSED_NON_PROD")
        )
    ).scalars().first()

    asset_ids = [
        a.id
        for a in (await db.execute(select(Asset).where(Asset.org_id == org.id))).scalars().all()
    ]
    kev_vuln = None
    if asset_ids:
        kev_vuln = (
            await db.execute(
                select(Vulnerability).where(
                    Vulnerability.asset_id.in_(asset_ids),
                    Vulnerability.is_cisa_kev.is_(True),
                )
            )
        ).scalars().first()

    tickets = [
        RemediationTicket(
            org_id=org.id,
            finding_type=FindingType.SUPPLY_CHAIN.value,
            finding_id=high_risk_vendor.id if high_risk_vendor else "vendor-supply-chain-01",
            title=(
                f"Pin SRI hashes & restrict CSP script-src for "
                f"{high_risk_vendor.vendor_name if high_risk_vendor else '3rd-Party Analytics/Chat SDK'}"
            ),
            severity="CRITICAL",
            owner_team=OwnerTeam.VENDOR_RISK_TPRM.value,
            status=TicketStatus.OPEN.value,
            sla_due_at=now + timedelta(days=3),
            external_ref="SEC-1041",
            notes="Transitive 4th-party CDN script loaded on production banking portals without Subresource Integrity.",
            created_at=now - timedelta(hours=3),
            updated_at=now - timedelta(hours=3),
        ),
        RemediationTicket(
            org_id=org.id,
            finding_type=FindingType.DRIFT.value,
            finding_id=exposed_drift.id if exposed_drift else "drift-uat-cards",
            title="Block public internet access to newly exposed UAT portal (uat-cards.demo-bank.sandbox.local)",
            severity="CRITICAL",
            owner_team=OwnerTeam.CLOUD_INFRA.value,
            status=TicketStatus.IN_PROGRESS.value,
            sla_due_at=now + timedelta(days=2),
            external_ref="SEC-1042",
            notes="Detected in Day-2 Drift scan with direct-origin IP exposure and 11-day expiring TLS certificate.",
            created_at=now - timedelta(hours=2),
            updated_at=now - timedelta(minutes=45),
        ),
        RemediationTicket(
            org_id=org.id,
            finding_type=FindingType.CVE.value,
            finding_id=kev_vuln.id if kev_vuln else "cve-2023-44487",
            title=(
                f"Remediate CISA KEV {kev_vuln.cve_id if kev_vuln else 'CVE-2023-44487'} "
                f"on unshielded exposed origin"
            ),
            severity="HIGH",
            owner_team=OwnerTeam.APPSEC.value,
            status=TicketStatus.OPEN.value,
            sla_due_at=now + timedelta(days=7),
            external_ref="SEC-1043",
            notes="Verified Likely Exploitable by Two-Stage CVE Judge (EPSS > 94%, no WAF/CDN shield).",
            created_at=now - timedelta(hours=1),
            updated_at=now - timedelta(hours=1),
        ),
    ]
    for ticket in tickets:
        db.add(ticket)

    audit_entries = [
        AuditLog(
            org_id=org.id,
            actor_role=actor_role.value,
            action_type="SCOPE_AUTHORIZED",
            target=org.name,
            details_json={
                "allowed_scope": org.allowed_scope,
                "mode": "PASSIVE_ONLY_ALLOWLISTED",
            },
            timestamp=now - timedelta(hours=4),
        ),
        AuditLog(
            org_id=org.id,
            actor_role=actor_role.value,
            action_type="SCAN_TRIGGERED",
            target=f"scan:{baseline_scan.id[:8]} (day1_baseline)",
            details_json={
                "scan_id": baseline_scan.id,
                "mode": "snapshot_replay",
                "assets_discovered": (baseline_scan.summary_json or {}).get("total_assets_discovered", 0),
            },
            timestamp=now - timedelta(hours=3, minutes=30),
        ),
        AuditLog(
            org_id=org.id,
            actor_role=actor_role.value,
            action_type="SCAN_TRIGGERED",
            target=f"scan:{drift_scan.id[:8]} (day2_drift)",
            details_json={
                "scan_id": drift_scan.id,
                "mode": "snapshot_replay",
                "assets_discovered": (drift_scan.summary_json or {}).get("total_assets_discovered", 0),
                "drift_events_detected": (drift_scan.summary_json or {}).get("drift_events_detected", 0),
            },
            timestamp=now - timedelta(hours=2, minutes=15),
        ),
        AuditLog(
            org_id=org.id,
            actor_role=AegisRole.SOC_ANALYST.value,
            action_type="TICKET_CREATED",
            target="SEC-1041",
            details_json={"finding_type": "SUPPLY_CHAIN", "owner_team": "Vendor Risk / TPRM", "severity": "CRITICAL"},
            timestamp=now - timedelta(hours=2),
        ),
        AuditLog(
            org_id=org.id,
            actor_role=actor_role.value,
            action_type="DEMO_SANDBOX_SEEDED",
            target=org.name,
            details_json={"tickets_seeded": len(tickets), "strictly_synthetic": True},
            timestamp=now,
        ),
    ]
    for entry in audit_entries:
        db.add(entry)

    await db.commit()
    return {"tickets_seeded": len(tickets), "audit_logs_seeded": len(audit_entries)}


@router.post(
    "/bootstrap-sandbox",
    status_code=status.HTTP_201_CREATED,
    summary="Load the 18+ asset Authorized Banking Sandbox with 2 chronological scans (Day 1 Baseline + Day 2 Drift)",
)
async def bootstrap_banking_sandbox(
    actor_role: AegisRole = Depends(require_roles(AegisRole.SECURITY_ADMIN)),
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
    drift events, tickets, and org audit logs first so repeated clicks always produce
    deterministic clean counts.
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

    ops_seeded = await _seed_demo_operations(db, org, baseline_scan, drift_scan, actor_role)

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
            "threat_intel_leads_count": drift_scan.summary_json.get("threat_intel_leads_count"),
            "oss_components_count": drift_scan.summary_json.get("oss_components_count"),
            "remediation_tickets_seeded": ops_seeded["tickets_seeded"],
            "triage_funnel": drift_scan.summary_json.get("triage_funnel"),
        },
    }
