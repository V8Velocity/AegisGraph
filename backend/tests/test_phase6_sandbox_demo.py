"""Phase 6 integration tests verifying the 18+ asset Authorized Banking Sandbox & 2-Scan Drift."""

from __future__ import annotations

import httpx
import pytest


@pytest.mark.asyncio
async def test_phase6_banking_sandbox_two_scan_drift_and_breach_simulation(
    api_client: httpx.AsyncClient,
) -> None:
    # Override global allowlist in test client? conftest uses aubank.in — let's check via dedicated app settings!
    # We test with default Settings (which includes demo-bank.sandbox.local) via conftest override update
    resp = await api_client.post("/api/v1/demo/bootstrap-sandbox", json={})
    assert resp.status_code == 201, resp.text
    body = resp.json()
    org_id = body["organization"]["id"]
    drift_scan_id = body["drift_scan"]["id"]

    # Day 1 -> 18 assets; Day 2 -> 19 assets (adds uat-cards.demo-bank.sandbox.local)
    assert body["baseline_scan"]["summary_json"]["total_assets_discovered"] == 18
    assert body["drift_scan"]["summary_json"]["total_assets_discovered"] == 19
    assert body["highlights"]["shadow_assets_detected"] >= 5
    assert body["highlights"]["exposed_non_prod_count"] >= 3
    assert body["highlights"]["total_apis_discovered"] >= 12
    assert body["highlights"]["shadow_apis_detected"] >= 4
    assert body["highlights"]["third_party_vendors"] >= 6
    assert body["highlights"]["fourth_party_vendors"] >= 3

    # Verify realistic CVE Triage Funnel (>80% false-positive noise reduction)
    funnel_resp = await api_client.get(f"/api/v1/vulnerabilities/triage-funnel/{drift_scan_id}")
    assert funnel_resp.status_code == 200
    funnel = funnel_resp.json()
    assert funnel["raw_cves_matched"] >= 100
    assert funnel["after_cpe_norm"] < funnel["raw_cves_matched"]
    assert funnel["after_epss_kev"] < funnel["after_cpe_norm"]
    assert funnel["verified_actionable"] <= funnel["after_epss_kev"]
    assert funnel["noise_reduction_pct"] >= 80.0

    # Verify Day 2 Drift events include all key jury-demo scenarios
    drift_resp = await api_client.get(f"/api/v1/drift/{org_id}", params={"scan_id": drift_scan_id})
    assert drift_resp.status_code == 200
    ev_types = set(drift_resp.json()["counts_by_type"].keys())
    assert {
        "NEW_SHADOW_ASSET",
        "EXPOSED_NON_PROD",
        "CERT_EXPIRING",
        "NEW_THIRD_PARTY",
        "CSP_WEAKENED",
        "NEW_API",
        "TECH_VERSION_DRIFT",
    }.issubset(ev_types)

    # Confirm distinct 11-day (uat-cards) & 19-day (legacy-diwali-campaign) expiring TLS cert alerts
    # and Severity-first ordering (Critical at Row #1)
    drift_items = drift_resp.json()["items"]
    assert drift_items[0]["severity"] == "Critical"
    sev_order = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}
    sev_ranks = [sev_order[ev["severity"]] for ev in drift_items]
    assert sev_ranks == sorted(sev_ranks)
    cert_alerts = [ev for ev in drift_items if ev["event_type"] == "CERT_EXPIRING"]
    cert_days = {ev["after_json"].get("days_to_expiry") for ev in cert_alerts}
    assert {11, 19}.issubset(cert_days)

    # Verify Analytics SDK breach simulation hits 3+ Production banking portals
    sim_resp = await api_client.post(
        f"/api/v1/graph/{org_id}/simulate-breach",
        json={"vendor_or_node_id": "www.googletagmanager.com"},
    )
    assert sim_resp.status_code == 200
    assert sim_resp.json()["blast_radius_summary"]["impacted_production_asset_count"] >= 3

    # Re-calling bootstrap-sandbox MUST cleanly reset prior demo rows (no duplicate drift inflation!)
    first_total_drift = (await api_client.get(f"/api/v1/drift/{org_id}")).json()["total"]
    resp2 = await api_client.post("/api/v1/demo/bootstrap-sandbox", json={})
    assert resp2.status_code == 201, resp2.text
    second_total_drift = (await api_client.get(f"/api/v1/drift/{org_id}")).json()["total"]
    assert second_total_drift == first_total_drift

    # Verify shadow assets have realistic, varied attribution confidence scores (not identical 77%)
    shadow_resp = await api_client.get("/api/v1/assets", params={"org_id": org_id, "is_shadow": True})
    assert shadow_resp.status_code == 200
    shadow_scores = {round(a["attribution_confidence"], 2) for a in shadow_resp.json()["items"]}
    assert len(shadow_scores) >= 5

    # Verify verdict-first default sorting, manual review sum, and Cloudflare WAF consistency on festive-offers
    vuln_resp = await api_client.get("/api/v1/vulnerabilities", params={"org_id": org_id, "limit": 200})
    assert vuln_resp.status_code == 200
    vbody = vuln_resp.json()
    assert (
        vbody["likely_exploitable_count"]
        + vbody["needs_manual_review_count"]
        + vbody["mitigated_by_waf_count"]
        + vbody["false_positive_count"]
        == vbody["total"]
    )
    verdict_order = {
        "Likely Exploitable": 1,
        "Needs Manual Review": 2,
        "Mitigated by Edge/WAF": 3,
        "Likely False Positive": 4,
    }
    ranks = [verdict_order[item["ai_verdict"]] for item in vbody["items"]]
    assert ranks == sorted(ranks)
    festive_jq = [
        item
        for item in vbody["items"]
        if item["cve_id"] == "CVE-2020-11022"
        and item["evidence_json"].get("asset_context_snapshot", {}).get("hostname")
        == "festive-offers.demo-bank.sandbox.local"
    ]
    assert len(festive_jq) == 1
    assert "Cloudflare WAF" in festive_jq[0]["ai_reasoning"]
    assert "Akamai" not in festive_jq[0]["ai_reasoning"]
