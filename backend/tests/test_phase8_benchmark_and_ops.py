"""Phase 8 pytest suite: Controlled Evaluation Benchmark, Remediation Tickets, SIEM/ITSM Exports & RBAC Audit Trail."""

from __future__ import annotations

import math

import httpx
import pytest


@pytest.mark.asyncio
async def test_phase8_controlled_benchmark_endpoint(api_client: httpx.AsyncClient) -> None:
    """Verify GET /api/v1/evaluation/benchmark/{org_id} returns real computed AI-vs-Baseline metrics."""
    boot = await api_client.post(
        "/api/v1/demo/bootstrap-sandbox",
        headers={"X-Aegis-Role": "SECURITY_ADMIN"},
    )
    assert boot.status_code == 201, boot.text
    org_id = boot.json()["organization"]["id"]

    resp = await api_client.get(
        f"/api/v1/evaluation/benchmark/{org_id}",
        params={"record_audit": "true"},
        headers={"X-Aegis-Role": "CISO_VIEWER"},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()

    assert data["org_id"] == org_id
    assert len(data["categories"]) == 4

    cat_map = {c["category_id"]: c for c in data["categories"]}
    assert set(cat_map.keys()) == {
        "asset_attribution",
        "environment_classification",
        "cve_applicability",
        "operational_quality",
    }

    # Ensure zero NaN / Infinity values across all metrics
    for cat in data["categories"]:
        for m in cat["metrics"]:
            assert math.isfinite(m["baseline_value"])
            assert math.isfinite(m["aegisgraph_value"])
            assert math.isfinite(m["delta"])

    cve_metrics = {m["metric_key"]: m for m in cat_map["cve_applicability"]["metrics"]}
    assert cve_metrics["cve_fpr_pct"]["baseline_value"] >= 50.0
    assert cve_metrics["cve_fpr_pct"]["aegisgraph_value"] <= 10.0
    assert cve_metrics["cve_recall_pct"]["aegisgraph_value"] >= 90.0

    ops_metrics = {m["metric_key"]: m for m in cat_map["operational_quality"]["metrics"]}
    assert ops_metrics["reproducible_evidence_pct"]["aegisgraph_value"] == 100.0
    assert ops_metrics["business_context_linked_pct"]["aegisgraph_value"] >= 90.0

    # Calibration buckets populated & monotonic (High accuracy >= Medium accuracy)
    cal = data["confidence_calibration"]
    buckets = {b["bucket"]: b for b in cal["buckets"]}
    high_bucket = buckets["High (>= 80%)"]
    med_bucket = buckets["Medium (60-79%)"]
    assert high_bucket["sample_count"] >= 20
    assert med_bucket["sample_count"] >= 1
    assert high_bucket["accuracy_pct"] >= med_bucket["accuracy_pct"]

    # Confirm BENCHMARK_EXECUTED audit log written
    logs_resp = await api_client.get(
        "/api/v1/ops/audit-logs",
        params={"org_id": org_id, "action_type": "BENCHMARK_EXECUTED"},
    )
    assert logs_resp.status_code == 200
    assert logs_resp.json()["total"] >= 1


@pytest.mark.asyncio
async def test_phase8_tickets_crud_and_demo_idempotency(api_client: httpx.AsyncClient) -> None:
    """Verify demo seeds 3 tickets idempotently and SOC_ANALYST can create & update remediation tickets."""
    boot1 = await api_client.post("/api/v1/demo/bootstrap-sandbox")
    assert boot1.status_code == 201
    org_id = boot1.json()["organization"]["id"]

    # Re-run bootstrap to verify zero ticket duplication
    boot2 = await api_client.post("/api/v1/demo/bootstrap-sandbox")
    assert boot2.status_code == 201

    list_resp = await api_client.get("/api/v1/ops/tickets", params={"org_id": org_id})
    assert list_resp.status_code == 200
    assert list_resp.json()["total"] == 3

    # Create a new ticket as SOC_ANALYST
    create_resp = await api_client.post(
        "/api/v1/ops/tickets",
        headers={"X-Aegis-Role": "SOC_ANALYST"},
        json={
            "org_id": org_id,
            "finding_type": "THREAT_LEAD",
            "finding_id": "lead-gist-001",
            "title": "Revoke exposed UAT sandbox key in public GitHub snippet",
            "severity": "CRITICAL",
            "notes": "Confirmed public gist leak via lawful passive monitor.",
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    ticket = create_resp.json()
    assert ticket["owner_team"] == "SOC L2"
    assert ticket["status"] == "OPEN"
    assert ticket["external_ref"].startswith("SEC-")

    # Patch ticket status & owner team
    patch_resp = await api_client.patch(
        f"/api/v1/ops/tickets/{ticket['id']}",
        headers={"X-Aegis-Role": "SOC_ANALYST"},
        json={
            "status": "IN_PROGRESS",
            "owner_team": "AppSec",
            "notes": "Key rotation initiated by AppSec.",
        },
    )
    assert patch_resp.status_code == 200, patch_resp.text
    updated = patch_resp.json()
    assert updated["status"] == "IN_PROGRESS"
    assert updated["owner_team"] == "AppSec"


@pytest.mark.asyncio
async def test_phase8_siem_cef_json_and_itsm_previews(api_client: httpx.AsyncClient) -> None:
    """Verify SIEM CEF, Normalized JSON, Jira Cloud, and ServiceNow webhook payload exports."""
    boot = await api_client.post("/api/v1/demo/bootstrap-sandbox")
    assert boot.status_code == 201
    org_id = boot.json()["organization"]["id"]

    # 1. SIEM CEF export
    cef_resp = await api_client.get(
        f"/api/v1/ops/export/siem/{org_id}",
        params={"format": "cef"},
        headers={"X-Aegis-Role": "SOC_ANALYST"},
    )
    assert cef_resp.status_code == 200, cef_resp.text
    cef_lines = [ln for ln in cef_resp.text.splitlines() if ln.strip()]
    assert len(cef_lines) >= 5
    assert all(ln.startswith("CEF:0|AegisGraph|EASM|1.0|") for ln in cef_lines)
    assert "cs1Label=Organization" in cef_lines[0]

    # 2. SIEM JSON export
    json_resp = await api_client.get(
        f"/api/v1/ops/export/siem/{org_id}",
        params={"format": "json"},
        headers={"X-Aegis-Role": "SOC_ANALYST"},
    )
    assert json_resp.status_code == 200, json_resp.text
    siem_json = json_resp.json()
    assert siem_json["schema"] == "aegisgraph.siem.v1"
    assert siem_json["event_count"] == len(siem_json["events"])
    assert siem_json["event_count"] >= 5

    # 3. Jira Cloud webhook preview
    jira_resp = await api_client.post(
        "/api/v1/ops/export/itsm-preview",
        headers={"X-Aegis-Role": "SOC_ANALYST"},
        json={
            "org_id": org_id,
            "target_system": "jira",
            "finding_type": "CVE",
            "finding_id": "CVE-2023-44487",
            "title": "Patch HTTP/2 Rapid Reset on exposed origin",
            "severity": "CRITICAL",
            "owner_team": "AppSec",
        },
    )
    assert jira_resp.status_code == 200, jira_resp.text
    jira_data = jira_resp.json()
    assert jira_data["target_system"] == "jira"
    assert jira_data["payload"]["fields"]["project"]["key"] == "SEC"
    assert jira_data["payload"]["fields"]["priority"]["name"] == "Highest"

    # 4. ServiceNow webhook preview
    sn_resp = await api_client.post(
        "/api/v1/ops/export/itsm-preview",
        headers={"X-Aegis-Role": "SECURITY_ADMIN"},
        json={
            "org_id": org_id,
            "target_system": "servicenow",
            "finding_type": "SUPPLY_CHAIN",
            "finding_id": "vendor-freshchat",
            "title": "Pin SRI hash for external chat SDK",
            "severity": "HIGH",
            "owner_team": "Vendor Risk / TPRM",
        },
    )
    assert sn_resp.status_code == 200, sn_resp.text
    sn_data = sn_resp.json()
    assert sn_data["target_system"] == "servicenow"
    assert sn_data["payload"]["assignment_group"] == "Vendor Risk / TPRM"


@pytest.mark.asyncio
async def test_phase8_rbac_enforcement_and_audit_trail(api_client: httpx.AsyncClient) -> None:
    """Verify strict RBAC 403 enforcement for CISO_VIEWER & SOC_ANALYST and immutable RBAC_DENIED logs."""
    boot = await api_client.post(
        "/api/v1/demo/bootstrap-sandbox",
        headers={"X-Aegis-Role": "SECURITY_ADMIN"},
    )
    assert boot.status_code == 201
    org_id = boot.json()["organization"]["id"]

    # CISO_VIEWER can read dashboards & audit logs
    assert (
        await api_client.get(
            "/api/v1/ops/audit-logs", headers={"X-Aegis-Role": "CISO_VIEWER"}
        )
    ).status_code == 200

    # CISO_VIEWER is blocked (403 RBAC_FORBIDDEN) on mutations & scans
    viewer_org = await api_client.post(
        "/api/v1/organizations",
        headers={"X-Aegis-Role": "CISO_VIEWER"},
        json={
            "name": "Unauthorized Viewer Org",
            "primary_domains": ["example.com"],
            "allowed_scope": ["example.com"],
        },
    )
    assert viewer_org.status_code == 403
    assert viewer_org.json()["detail"]["error"] == "RBAC_FORBIDDEN"

    viewer_scan = await api_client.post(
        "/api/v1/scans/start",
        headers={"X-Aegis-Role": "CISO_VIEWER"},
        json={"org_id": org_id, "mode": "snapshot_replay"},
    )
    assert viewer_scan.status_code == 403
    assert viewer_scan.json()["detail"]["error"] == "RBAC_FORBIDDEN"

    viewer_ticket = await api_client.post(
        "/api/v1/ops/tickets",
        headers={"X-Aegis-Role": "CISO_VIEWER"},
        json={
            "org_id": org_id,
            "finding_type": "CVE",
            "finding_id": "cve-1",
            "title": "Blocked viewer ticket",
            "severity": "HIGH",
        },
    )
    assert viewer_ticket.status_code == 403
    assert viewer_ticket.json()["detail"]["error"] == "RBAC_FORBIDDEN"

    viewer_siem = await api_client.get(
        f"/api/v1/ops/export/siem/{org_id}",
        headers={"X-Aegis-Role": "CISO_VIEWER"},
    )
    assert viewer_siem.status_code == 403

    # SOC_ANALYST is blocked from authorizing scopes and triggering scans, but CAN review leads
    analyst_scan = await api_client.post(
        "/api/v1/scans/start",
        headers={"X-Aegis-Role": "SOC_ANALYST"},
        json={"org_id": org_id, "mode": "snapshot_replay"},
    )
    assert analyst_scan.status_code == 403
    assert analyst_scan.json()["detail"]["error"] == "RBAC_FORBIDDEN"

    leads = (await api_client.get("/api/v1/threat-intel", params={"org_id": org_id})).json()["items"]
    assert len(leads) > 0
    lead_id = leads[0]["id"]

    viewer_lead = await api_client.patch(
        f"/api/v1/threat-intel/{lead_id}/status",
        headers={"X-Aegis-Role": "CISO_VIEWER"},
        json={"verification_status": "ANALYST_CONFIRMED", "rationale": "Should fail"},
    )
    assert viewer_lead.status_code == 403

    analyst_lead = await api_client.patch(
        f"/api/v1/threat-intel/{lead_id}/status",
        headers={"X-Aegis-Role": "SOC_ANALYST"},
        json={"verification_status": "ANALYST_CONFIRMED", "rationale": "Verified by SOC L2"},
    )
    assert analyst_lead.status_code == 200

    # Verify RBAC_DENIED & LEAD_STATUS_UPDATED are logged immutably
    denied_logs = await api_client.get(
        "/api/v1/ops/audit-logs",
        params={"action_type": "RBAC_DENIED"},
    )
    assert denied_logs.status_code == 200
    assert denied_logs.json()["total"] >= 5

    lead_logs = await api_client.get(
        "/api/v1/ops/audit-logs",
        params={"org_id": org_id, "action_type": "LEAD_STATUS_UPDATED"},
    )
    assert lead_logs.status_code == 200
    assert lead_logs.json()["total"] >= 1
