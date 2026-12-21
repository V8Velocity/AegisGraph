"""
Phase 8 API Endpoints:
  - Controlled AI-vs-Baseline Evaluation Benchmark (`GET /api/v1/evaluation/benchmark/{org_id}`)
  - Remediation Ticket Workflow (`POST/GET/PATCH /api/v1/ops/tickets`)
  - SIEM CEF & Normalized JSON Export (`GET /api/v1/ops/export/siem/{org_id}?format=cef|json`)
  - ITSM / SOAR Webhook Payload Preview (`POST /api/v1/ops/export/itsm-preview`)
  - Immutable RBAC Audit Trail (`GET /api/v1/ops/audit-logs`)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Union

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.rbac import AegisRole, get_actor_role, record_audit_log, require_roles
from app.db.session import get_db
from app.models.asset import Asset
from app.models.drift_event import DriftEvent
from app.models.operations import (
    AuditLog,
    FindingType,
    OwnerTeam,
    RemediationTicket,
    TicketStatus,
)
from app.models.organization import Organization
from app.models.third_party import ThirdParty
from app.models.threat_intel import ThreatIntelLead, VerificationStatus
from app.models.vulnerability import AIVerdict, Vulnerability
from app.schemas.phase8 import (
    AuditLogListResponse,
    AuditLogResponse,
    EvaluationBenchmarkResponse,
    ITSMPreviewRequest,
    ITSMPreviewResponse,
    RemediationTicketCreate,
    RemediationTicketListResponse,
    RemediationTicketResponse,
    RemediationTicketUpdate,
)
from app.services.evaluation.benchmark import EvaluationBenchmarkEngine

router = APIRouter(tags=["Evaluation, Operations & Governance"])

_DEFAULT_TEAM_BY_FINDING: Dict[str, str] = {
    FindingType.CVE.value: OwnerTeam.APPSEC.value,
    FindingType.SUPPLY_CHAIN.value: OwnerTeam.VENDOR_RISK_TPRM.value,
    FindingType.SHADOW_ASSET.value: OwnerTeam.CLOUD_INFRA.value,
    FindingType.DRIFT.value: OwnerTeam.CLOUD_INFRA.value,
    FindingType.THREAT_LEAD.value: OwnerTeam.SOC_L2.value,
}

_SLA_DAYS_BY_SEVERITY: Dict[str, int] = {
    "CRITICAL": 3,
    "HIGH": 7,
    "MEDIUM": 14,
    "LOW": 30,
}

_STATUS_SORT_ORDER = {
    TicketStatus.OPEN.value: 1,
    TicketStatus.IN_PROGRESS.value: 2,
    TicketStatus.ACCEPTED_RISK.value: 3,
    TicketStatus.MITIGATED.value: 4,
}

_SEVERITY_SORT_ORDER = {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 3, "LOW": 4}
_CEF_SEVERITY_MAP = {"CRITICAL": 10, "HIGH": 8, "MEDIUM": 5, "LOW": 3}


def _cef_escape_header(value: str) -> str:
    return value.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ").replace("\r", " ")


def _cef_escape_ext(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\n", " ")
        .replace("\r", " ")
    )


async def _next_external_ref(db: AsyncSession) -> str:
    count = (await db.execute(select(func.count(RemediationTicket.id)))).scalar_one() or 0
    candidate_num = 1041 + int(count)
    existing_refs = set(
        (await db.execute(select(RemediationTicket.external_ref))).scalars().all()
    )
    while f"SEC-{candidate_num}" in existing_refs:
        candidate_num += 1
    return f"SEC-{candidate_num}"


# ---------------------------------------------------------------------------
# 1. Controlled Evaluation Benchmark
# ---------------------------------------------------------------------------


@router.get(
    "/evaluation/benchmark/{org_id}",
    response_model=EvaluationBenchmarkResponse,
    summary="Run reproducible AI-vs-Baseline evaluation benchmark for an organization",
)
async def get_evaluation_benchmark(
    org_id: str,
    record_audit: bool = Query(
        default=False,
        description="Set true when manually triggered to log BENCHMARK_EXECUTED in audit_logs.",
    ),
    actor_role: AegisRole = Depends(get_actor_role),
    db: AsyncSession = Depends(get_db),
) -> EvaluationBenchmarkResponse:
    """
    Executes the reproducible controlled evaluation harness comparing Naive Rule-Based
    Baseline vs. AegisGraph AI across Asset Attribution, Environment Classification,
    CVE False-Positive Reduction, Confidence Calibration, and Live Operational Telemetry.
    Accessible to all RBAC roles (including read-only CISO_VIEWER).
    """
    org = (
        await db.execute(select(Organization).where(Organization.id == org_id))
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Organization '{org_id}' not found.",
        )

    engine = EvaluationBenchmarkEngine(db)
    result = await engine.run(org_id=org.id)

    if record_audit:
        await record_audit_log(
            db,
            actor_role=actor_role.value,
            action_type="BENCHMARK_EXECUTED",
            target=org.name,
            org_id=org.id,
            details_json={
                "dataset_version": result.get("dataset_version"),
                "cve_false_positive_rate_baseline_pct": result["headline_comparison"].get(
                    "cve_false_positive_rate_baseline_pct"
                ),
                "cve_false_positive_rate_aegis_pct": result["headline_comparison"].get(
                    "cve_false_positive_rate_aegis_pct"
                ),
                "evidence_coverage_aegis_pct": result["headline_comparison"].get(
                    "evidence_coverage_aegis_pct"
                ),
            },
            commit=True,
        )

    return EvaluationBenchmarkResponse(**result)


# ---------------------------------------------------------------------------
# 2. Remediation Ticket Workflow
# ---------------------------------------------------------------------------


@router.post(
    "/ops/tickets",
    response_model=RemediationTicketResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a remediation ticket linked to an AegisGraph finding",
)
async def create_remediation_ticket(
    payload: RemediationTicketCreate,
    actor_role: AegisRole = Depends(
        require_roles(AegisRole.SOC_ANALYST, AegisRole.SECURITY_ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
) -> RemediationTicketResponse:
    org = (
        await db.execute(select(Organization).where(Organization.id == payload.org_id))
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Organization '{payload.org_id}' not found.",
        )

    now = datetime.now(timezone.utc)
    owner_team = payload.owner_team or _DEFAULT_TEAM_BY_FINDING.get(
        payload.finding_type, OwnerTeam.APPSEC.value
    )
    sla_days = _SLA_DAYS_BY_SEVERITY.get(payload.severity, 7)
    external_ref = (
        payload.external_ref.strip()
        if payload.external_ref and payload.external_ref.strip()
        else await _next_external_ref(db)
    )

    ticket = RemediationTicket(
        org_id=org.id,
        finding_type=payload.finding_type,
        finding_id=payload.finding_id.strip(),
        title=payload.title.strip(),
        severity=payload.severity,
        owner_team=owner_team,
        status=TicketStatus.OPEN.value,
        sla_due_at=now + timedelta(days=sla_days),
        external_ref=external_ref,
        notes=payload.notes.strip() if payload.notes and payload.notes.strip() else None,
        created_at=now,
        updated_at=now,
    )
    db.add(ticket)
    await db.flush()

    await record_audit_log(
        db,
        actor_role=actor_role.value,
        action_type="TICKET_CREATED",
        target=ticket.external_ref,
        org_id=org.id,
        details_json={
            "ticket_id": ticket.id,
            "finding_type": ticket.finding_type,
            "finding_id": ticket.finding_id,
            "severity": ticket.severity,
            "owner_team": ticket.owner_team,
            "title": ticket.title,
        },
        commit=False,
    )

    await db.commit()
    await db.refresh(ticket)
    return RemediationTicketResponse.model_validate(ticket)


@router.get(
    "/ops/tickets",
    response_model=RemediationTicketListResponse,
    summary="List remediation tickets filtered by organization, status, owner team, or finding type",
)
async def list_remediation_tickets(
    org_id: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    owner_team: Optional[str] = Query(default=None),
    finding_type: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> RemediationTicketListResponse:
    stmt = select(RemediationTicket)
    if org_id:
        stmt = stmt.where(RemediationTicket.org_id == org_id)
    if status_filter:
        stmt = stmt.where(RemediationTicket.status == status_filter.strip().upper())
    if owner_team:
        stmt = stmt.where(RemediationTicket.owner_team == owner_team.strip())
    if finding_type:
        stmt = stmt.where(RemediationTicket.finding_type == finding_type.strip().upper())

    rows = (await db.execute(stmt)).scalars().all()
    rows.sort(
        key=lambda t: (
            _STATUS_SORT_ORDER.get(t.status, 9),
            _SEVERITY_SORT_ORDER.get(t.severity.upper(), 9),
            -(t.created_at.timestamp() if t.created_at else 0.0),
        )
    )

    counts_by_status: Dict[str, int] = {}
    counts_by_team: Dict[str, int] = {}
    for row in rows:
        counts_by_status[row.status] = counts_by_status.get(row.status, 0) + 1
        counts_by_team[row.owner_team] = counts_by_team.get(row.owner_team, 0) + 1

    return RemediationTicketListResponse(
        total=len(rows),
        counts_by_status=counts_by_status,
        counts_by_team=counts_by_team,
        items=[RemediationTicketResponse.model_validate(r) for r in rows[:limit]],
    )


@router.patch(
    "/ops/tickets/{ticket_id}",
    response_model=RemediationTicketResponse,
    summary="Update remediation ticket status, owner team, or notes",
)
async def update_remediation_ticket(
    ticket_id: str,
    payload: RemediationTicketUpdate,
    actor_role: AegisRole = Depends(
        require_roles(AegisRole.SOC_ANALYST, AegisRole.SECURITY_ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
) -> RemediationTicketResponse:
    ticket = (
        await db.execute(select(RemediationTicket).where(RemediationTicket.id == ticket_id))
    ).scalar_one_or_none()
    if ticket is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Remediation ticket '{ticket_id}' not found.",
        )

    changes: Dict[str, Any] = {}
    if payload.status is not None and payload.status != ticket.status:
        changes["status"] = {"before": ticket.status, "after": payload.status}
        ticket.status = payload.status
    if payload.owner_team is not None and payload.owner_team != ticket.owner_team:
        changes["owner_team"] = {"before": ticket.owner_team, "after": payload.owner_team}
        ticket.owner_team = payload.owner_team
    if payload.notes is not None:
        cleaned_notes = payload.notes.strip() or None
        if cleaned_notes != ticket.notes:
            changes["notes_updated"] = True
            ticket.notes = cleaned_notes

    ticket.updated_at = datetime.now(timezone.utc)

    await record_audit_log(
        db,
        actor_role=actor_role.value,
        action_type="TICKET_UPDATED",
        target=ticket.external_ref,
        org_id=ticket.org_id,
        details_json={"ticket_id": ticket.id, "changes": changes},
        commit=False,
    )

    await db.commit()
    await db.refresh(ticket)
    return RemediationTicketResponse.model_validate(ticket)


# ---------------------------------------------------------------------------
# 3. SIEM Export (CEF & Normalized JSON)
# ---------------------------------------------------------------------------


@router.get(
    "/ops/export/siem/{org_id}",
    response_model=None,
    summary="Export live AegisGraph alerts in SIEM CEF (Common Event Format) or Normalized JSON",
)
async def export_siem_alerts(
    org_id: str,
    format: str = Query(default="cef", pattern="^(cef|json)$"),
    actor_role: AegisRole = Depends(
        require_roles(AegisRole.SOC_ANALYST, AegisRole.SECURITY_ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
) -> Union[PlainTextResponse, JSONResponse]:
    """
    Exports real organization findings (actionable CVEs, high-risk supply-chain vendors,
    drift alerts, exposed non-prod assets, and lawful threat-intel leads) into SIEM-ready
    ArcSight/Splunk/Sentinel/QRadar CEF lines or Normalized JSON.
    """
    org = (
        await db.execute(select(Organization).where(Organization.id == org_id))
    ).scalar_one_or_none()
    if org is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Organization '{org_id}' not found.",
        )

    assets = (
        await db.execute(select(Asset).where(Asset.org_id == org.id))
    ).scalars().all()
    asset_map = {a.id: a for a in assets}
    asset_ids = list(asset_map.keys())

    events: List[Dict[str, Any]] = []
    now = datetime.now(timezone.utc)

    # 1. Actionable / Manual-Review CVEs
    if asset_ids:
        vulns = (
            await db.execute(
                select(Vulnerability).where(
                    Vulnerability.asset_id.in_(asset_ids),
                    Vulnerability.ai_verdict.in_(
                        [AIVerdict.LIKELY_EXPLOITABLE.value, AIVerdict.NEEDS_MANUAL_REVIEW.value]
                    ),
                )
            )
        ).scalars().all()
        for v in vulns:
            asset = asset_map.get(v.asset_id)
            sev = "CRITICAL" if (v.is_cisa_kev or (v.cvss_score or 0) >= 9.0) else (v.cvss_severity or "HIGH").upper()
            events.append(
                {
                    "event_id": f"CVE-{v.cve_id}",
                    "category": "VULNERABILITY",
                    "severity": sev,
                    "title": f"{v.cve_id} ({v.ai_verdict}) on {asset.hostname if asset else v.asset_id}",
                    "host": asset.hostname if asset else v.asset_id,
                    "environment": asset.environment if asset else "Unknown",
                    "confidence": round(float(v.ai_confidence or 0.0), 3),
                    "timestamp": (v.last_seen or v.first_seen or now).isoformat(),
                    "evidence": f"CVSS={v.cvss_score} EPSS={v.epss_score} KEV={v.is_cisa_kev}",
                    "message": v.ai_reasoning or v.raw_description or "",
                }
            )

    # 2. High-risk Third-Party / Fourth-Party Vendors
    vendors = (
        await db.execute(
            select(ThirdParty).where(
                ThirdParty.org_id == org.id,
                ThirdParty.risk_score >= 60.0,
            )
        )
    ).scalars().all()
    for tp in vendors:
        sev = "CRITICAL" if tp.risk_score >= 80 else "HIGH"
        factors = tp.risk_factors_json or []
        factor_summary = ", ".join(
            f.get("factor", str(f)) if isinstance(f, dict) else str(f) for f in factors[:3]
        )
        events.append(
            {
                "event_id": f"TPRM-{tp.id[:8]}",
                "category": "SUPPLY_CHAIN",
                "severity": sev,
                "title": f"{tp.tier} Supply-Chain Risk: {tp.vendor_name} ({tp.domain})",
                "host": tp.domain,
                "environment": "External",
                "confidence": 0.92,
                "timestamp": (tp.last_seen or now).isoformat(),
                "evidence": factor_summary or f"RiskScore={tp.risk_score}",
                "message": f"{tp.vendor_name} ({tp.category}) scored {tp.risk_score}/100 supply-chain risk.",
            }
        )

    # 3. Critical & High Drift Events
    drifts = (
        await db.execute(
            select(DriftEvent).where(
                DriftEvent.org_id == org.id,
                DriftEvent.severity.in_(["CRITICAL", "HIGH"]),
            )
        )
    ).scalars().all()
    for d in drifts:
        after_host = (d.after_json or {}).get("hostname") or (d.after_json or {}).get("domain") or org.name
        events.append(
            {
                "event_id": f"DRIFT-{d.event_type}",
                "category": "ATTACK_SURFACE_DRIFT",
                "severity": d.severity.upper(),
                "title": d.title,
                "host": str(after_host),
                "environment": str((d.after_json or {}).get("environment", "External")),
                "confidence": 0.95,
                "timestamp": (d.detected_at or now).isoformat(),
                "evidence": f"event_type={d.event_type} scan={d.current_scan_id[:8]}",
                "message": d.title,
            }
        )

    # 4. Non-Dismissed Threat Intel Leads (redacted excerpts only)
    leads = (
        await db.execute(
            select(ThreatIntelLead).where(
                ThreatIntelLead.org_id == org.id,
                ThreatIntelLead.verification_status != VerificationStatus.DISMISSED.value,
            )
        )
    ).scalars().all()
    for lead in leads:
        events.append(
            {
                "event_id": f"TI-{lead.category}",
                "category": "THREAT_INTEL",
                "severity": lead.severity.upper(),
                "title": f"[{lead.verification_status}] {lead.title}",
                "host": lead.indicator_value,
                "environment": "External",
                "confidence": round(float(lead.confidence_score or 0.0), 3),
                "timestamp": (lead.observed_at or now).isoformat(),
                "evidence": f"source={lead.source_name} status={lead.verification_status}",
                "message": lead.safe_excerpt,
            }
        )

    # Sort highest severity first
    events.sort(
        key=lambda e: (
            _SEVERITY_SORT_ORDER.get(e["severity"], 9),
            e["category"],
            e["title"],
        )
    )

    await record_audit_log(
        db,
        actor_role=actor_role.value,
        action_type="SIEM_EXPORT",
        target=f"siem:{format}:{org.name}",
        org_id=org.id,
        details_json={"format": format, "event_count": len(events)},
        commit=True,
    )

    if format == "cef":
        cef_lines: List[str] = []
        for ev in events:
            cef_sev = _CEF_SEVERITY_MAP.get(ev["severity"], 5)
            try:
                ts_ms = int(datetime.fromisoformat(ev["timestamp"]).timestamp() * 1000)
            except Exception:
                ts_ms = int(now.timestamp() * 1000)
            line = (
                f"CEF:0|AegisGraph|EASM|1.0|"
                f"{_cef_escape_header(ev['event_id'])}|"
                f"{_cef_escape_header(ev['title'])}|"
                f"{cef_sev}|"
                f"rt={ts_ms} "
                f"dhost={_cef_escape_ext(str(ev['host']))} "
                f"cat={_cef_escape_ext(ev['category'])} "
                f"cs1Label=Organization cs1={_cef_escape_ext(org.name)} "
                f"cs2Label=Evidence cs2={_cef_escape_ext(str(ev['evidence']))} "
                f"cfp1Label=Confidence cfp1={ev['confidence']} "
                f"msg={_cef_escape_ext(str(ev['message'])[:240])}"
            )
            cef_lines.append(line)

        body = "\n".join(cef_lines) + ("\n" if cef_lines else "")
        return PlainTextResponse(
            content=body,
            media_type="text/plain; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="aegisgraph-siem-{org.id[:8]}.cef"'
            },
        )

    return JSONResponse(
        content={
            "schema": "aegisgraph.siem.v1",
            "org_id": org.id,
            "organization": org.name,
            "exported_at": now.isoformat(),
            "exported_by_role": actor_role.value,
            "event_count": len(events),
            "events": events,
        },
        headers={
            "Content-Disposition": f'attachment; filename="aegisgraph-siem-{org.id[:8]}.json"'
        },
    )


# ---------------------------------------------------------------------------
# 4. ITSM / SOAR Webhook Payload Preview (Jira Cloud / ServiceNow)
# ---------------------------------------------------------------------------


@router.post(
    "/ops/export/itsm-preview",
    response_model=ITSMPreviewResponse,
    summary="Generate a realistic Jira Cloud or ServiceNow webhook JSON payload for any finding",
)
async def preview_itsm_webhook(
    payload: ITSMPreviewRequest,
    actor_role: AegisRole = Depends(
        require_roles(AegisRole.SOC_ANALYST, AegisRole.SECURITY_ADMIN)
    ),
    db: AsyncSession = Depends(get_db),
) -> ITSMPreviewResponse:
    target_sys = payload.target_system.strip().lower()
    if target_sys not in {"jira", "servicenow"}:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="target_system must be 'jira' or 'servicenow'.",
        )

    now = datetime.now(timezone.utc)
    sev = payload.severity.strip().upper()
    summary_text = payload.summary or payload.title
    action_text = payload.recommended_action or "Review evidence in AegisGraph and apply remediation playbook."
    evidence_text = payload.evidence_excerpt or f"Linked finding ID: {payload.finding_id}"

    if target_sys == "jira":
        jira_priority = {
            "CRITICAL": "Highest",
            "HIGH": "High",
            "MEDIUM": "Medium",
            "LOW": "Low",
        }.get(sev, "High")
        webhook_payload = {
            "fields": {
                "project": {"key": "SEC"},
                "issuetype": {"name": "Security Finding"},
                "priority": {"name": jira_priority},
                "summary": f"[AegisGraph][{sev}] {payload.title}",
                "labels": [
                    "aegisgraph-easm",
                    payload.finding_type.lower(),
                    payload.owner_team.lower().replace(" ", "-").replace("/", "-"),
                ],
                "description": {
                    "type": "doc",
                    "version": 1,
                    "content": [
                        {
                            "type": "paragraph",
                            "content": [
                                {"type": "text", "text": f"Finding Summary: {summary_text}"}
                            ],
                        },
                        {
                            "type": "paragraph",
                            "content": [
                                {"type": "text", "text": f"Reproducible Evidence: {evidence_text}"}
                            ],
                        },
                        {
                            "type": "paragraph",
                            "content": [
                                {"type": "text", "text": f"Recommended Action: {action_text}"}
                            ],
                        },
                    ],
                },
                "customfield_10042_owner_team": payload.owner_team,
                "customfield_10043_finding_id": payload.finding_id,
                "customfield_10044_finding_type": payload.finding_type,
            }
        }
        simulated_endpoint = "https://au-secops.atlassian.net/rest/api/3/issue"
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Basic <REDACTED_JIRA_API_TOKEN>",
            "X-AegisGraph-Signature": "sha256=<HMAC_WEBHOOK_SIGNATURE>",
        }
    else:
        sn_urgency = {"CRITICAL": "1", "HIGH": "2", "MEDIUM": "3", "LOW": "3"}.get(sev, "2")
        webhook_payload = {
            "short_description": f"[AegisGraph][{sev}] {payload.title}",
            "category": "Security",
            "subcategory": payload.finding_type,
            "urgency": sn_urgency,
            "impact": sn_urgency,
            "assignment_group": payload.owner_team,
            "correlation_id": f"aegisgraph:{payload.finding_type}:{payload.finding_id}",
            "description": summary_text,
            "work_notes": (
                f"Evidence: {evidence_text}\n"
                f"Recommended Remediation: {action_text}\n"
                f"Generated by AegisGraph EASM ({actor_role.value})"
            ),
        }
        simulated_endpoint = "https://au-bank.service-now.com/api/now/table/incident"
        headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer <REDACTED_SERVICENOW_TOKEN>",
            "X-AegisGraph-Source": "AegisGraph-EASM-v1",
        }

    await record_audit_log(
        db,
        actor_role=actor_role.value,
        action_type="ITSM_WEBHOOK_PREVIEW",
        target=f"{target_sys}:{payload.finding_id}",
        org_id=payload.org_id,
        details_json={
            "target_system": target_sys,
            "finding_type": payload.finding_type,
            "severity": sev,
            "owner_team": payload.owner_team,
        },
        commit=True,
    )

    return ITSMPreviewResponse(
        target_system=target_sys,
        simulated_endpoint=simulated_endpoint,
        http_method="POST",
        headers=headers,
        payload=webhook_payload,
        generated_at=now,
    )


# ---------------------------------------------------------------------------
# 5. Immutable RBAC Audit Trail
# ---------------------------------------------------------------------------


@router.get(
    "/ops/audit-logs",
    response_model=AuditLogListResponse,
    summary="List chronological immutable RBAC and governance audit logs",
)
async def list_audit_logs(
    org_id: Optional[str] = Query(default=None),
    actor_role: Optional[str] = Query(default=None),
    action_type: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
) -> AuditLogListResponse:
    stmt = select(AuditLog)
    if org_id:
        # Include org-scoped events AND global RBAC/governance events (org_id IS NULL)
        stmt = stmt.where((AuditLog.org_id == org_id) | (AuditLog.org_id.is_(None)))
    if actor_role:
        stmt = stmt.where(AuditLog.actor_role == actor_role.strip().upper())
    if action_type:
        stmt = stmt.where(AuditLog.action_type == action_type.strip().upper())

    stmt = stmt.order_by(AuditLog.timestamp.desc())
    rows = (await db.execute(stmt)).scalars().all()

    counts_by_role: Dict[str, int] = {}
    counts_by_action: Dict[str, int] = {}
    for row in rows:
        counts_by_role[row.actor_role] = counts_by_role.get(row.actor_role, 0) + 1
        counts_by_action[row.action_type] = counts_by_action.get(row.action_type, 0) + 1

    return AuditLogListResponse(
        total=len(rows),
        counts_by_role=counts_by_role,
        counts_by_action=counts_by_action,
        items=[AuditLogResponse.model_validate(r) for r in rows[:limit]],
    )
