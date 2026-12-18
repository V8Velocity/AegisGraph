"""End-to-end async FastAPI integration tests for Phase 1 endpoints."""

from __future__ import annotations

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_inventory import APIInventory
from app.models.asset_snapshot import AssetSnapshot


@pytest.mark.asyncio
async def test_full_phase1_discovery_workflow_and_guardrail_rejection(
    api_client: httpx.AsyncClient,
    db_session: AsyncSession,
) -> None:
    # 1. Health check
    health_resp = await api_client.get("/health")
    assert health_resp.status_code == 200
    assert health_resp.json()["status"] == "ok"

    # 2. Register AU Small Finance Bank with CMDB known inventory
    org_payload = {
        "name": "AU Small Finance Bank",
        "primary_domains": ["aubank.in"],
        "allowed_scope": ["aubank.in", "*.aubank.in"],
        "known_inventory": ["aubank.in", "netbanking.aubank.in", "api.aubank.in"],
        "expected_tls_orgs": ["AU Small Finance Bank Limited"],
        "brand_favicon_hashes": ["-1492837461"],
    }
    org_resp = await api_client.post("/api/v1/organizations", json=org_payload)
    assert org_resp.status_code == 201
    org_data = org_resp.json()
    org_id = org_data["id"]
    assert org_data["name"] == "AU Small Finance Bank"

    # 3. Attempt scan on unauthorized domain -> MUST be rejected with HTTP 403
    blocked_resp = await api_client.post(
        "/api/v1/scans/start",
        json={
            "org_id": org_id,
            "mode": "snapshot_replay",
            "target_domains": ["evil-aubank.in"],
        },
    )
    assert blocked_resp.status_code == 403
    assert blocked_resp.json()["detail"]["error"] == "TARGET_NOT_ALLOWED"

    # Also verify private IP / SSRF attempt is rejected with HTTP 403
    ssrf_resp = await api_client.post(
        "/api/v1/scans/start",
        json={
            "org_id": org_id,
            "mode": "snapshot_replay",
            "target_domains": ["169.254.169.254"],
        },
    )
    assert ssrf_resp.status_code == 403

    # 4. Run authorized passive discovery scan in deterministic snapshot_replay mode
    scan_resp = await api_client.post(
        "/api/v1/scans/start",
        json={
            "org_id": org_id,
            "mode": "snapshot_replay",
            "target_domains": ["aubank.in"],
        },
    )
    assert scan_resp.status_code == 201
    scan_data = scan_resp.json()
    scan_id = scan_data["id"]
    assert scan_data["status"] == "completed"
    assert scan_data["summary_json"]["total_assets_discovered"] == 7
    assert scan_data["summary_json"]["shadow_assets_detected"] == 4
    assert scan_data["summary_json"]["known_assets_verified"] == 3

    # 5. Fetch scan status via GET /api/v1/scans/{scan_id}
    get_scan_resp = await api_client.get(f"/api/v1/scans/{scan_id}")
    assert get_scan_resp.status_code == 200
    assert get_scan_resp.json()["id"] == scan_id

    # 6. Filter assets for Shadow Assets only
    shadow_resp = await api_client.get(
        "/api/v1/assets",
        params={"org_id": org_id, "is_shadow": "true", "min_confidence": 0.4},
    )
    assert shadow_resp.status_code == 200
    shadow_body = shadow_resp.json()
    assert shadow_body["total"] == 4
    assert shadow_body["shadow_count"] == 4

    shadow_hostnames = {item["hostname"] for item in shadow_body["items"]}
    assert shadow_hostnames == {
        "uat-cards.aubank.in",
        "legacy-partner-portal.aubank.in",
        "au-statements-staging.aubank.in",
        "offers-promo.aubank.in",
    }

    # Verify every asset attaches rich structured evidence_json explaining attribution
    for asset in shadow_body["items"]:
        assert asset["is_shadow"] is True
        assert asset["attribution_confidence"] >= 0.4
        assert "summary" in asset["evidence_json"]
        assert len(asset["evidence_json"]["matched_signals"]) >= 1
        assert asset["evidence_json"]["shadow_assessment"]["is_shadow"] is True

    # 7. Run a second scan and confirm assets are upserted (no duplicates) while snapshots append
    scan2_resp = await api_client.post(
        "/api/v1/scans/start",
        json={"org_id": org_id, "mode": "snapshot_replay"},
    )
    assert scan2_resp.status_code == 201
    assert scan2_resp.json()["summary_json"]["new_assets"] == 0
    assert scan2_resp.json()["summary_json"]["updated_assets"] == 7

    snapshot_total = (
        await db_session.execute(select(func.count(AssetSnapshot.id)))
    ).scalar_one()
    assert snapshot_total == 14

    # 8. Phase 2: Verify Environment Classification Summary & Exposed Non-Prod Alerts
    env_resp = await api_client.get(
        "/api/v1/environments/summary",
        params={"org_id": org_id},
    )
    assert env_resp.status_code == 200
    env_data = env_resp.json()
    assert env_data["total_assets"] == 7
    assert env_data["exposed_non_prod_count"] >= 2
    assert env_data["counts_by_environment"]["Production"] >= 4
    assert env_data["counts_by_environment"]["UAT"] >= 2

    exposed_hosts = {alert["hostname"] for alert in env_data["exposed_non_prod_alerts"]}
    assert "uat-cards.aubank.in" in exposed_hosts
    assert "au-statements-staging.aubank.in" in exposed_hosts
    for alert in env_data["exposed_non_prod_alerts"]:
        assert len(alert["env_evidence_json"]) >= 1

    # 9. Phase 2: Verify API Inventory filtering & Shadow API forensic evidence
    all_apis_resp = await api_client.get("/api/v1/apis", params={"org_id": org_id})
    assert all_apis_resp.status_code == 200
    all_apis = all_apis_resp.json()
    assert all_apis["total"] >= 10
    assert all_apis["documented_count"] == 2
    assert all_apis["shadow_api_count"] >= 8
    assert all_apis["internal_leaked_count"] >= 2

    # Filter by protocol=GraphQL
    gql_resp = await api_client.get(
        "/api/v1/apis",
        params={"org_id": org_id, "protocol": "GraphQL", "is_shadow_api": "true"},
    )
    assert gql_resp.status_code == 200
    assert gql_resp.json()["total"] >= 1

    # Filter by exposure_level=Internal-Leaked (catches leaked UAT API from production JS + CSP)
    leaked_resp = await api_client.get(
        "/api/v1/apis",
        params={"org_id": org_id, "exposure_level": "Internal-Leaked"},
    )
    assert leaked_resp.status_code == 200
    leaked_urls = {item["endpoint_url"] for item in leaked_resp.json()["items"]}
    assert "https://uat-api.aubank.in/v1/cards/offers" in leaked_urls

    # Confirm JS forensic code_snippet & script_filename exist in evidence_json
    js_leaked = next(
        item
        for item in leaked_resp.json()["items"]
        if item["endpoint_url"] == "https://uat-api.aubank.in/v1/cards/offers"
    )
    assert js_leaked["auth_mechanism"] == "OAuth2/Bearer"
    assert js_leaked["evidence_json"]["script_filename"] == "app.a8f31c.min.js"
    assert "uat-api.aubank.in/v1/cards/offers" in js_leaked["evidence_json"]["code_snippet"]

    # Confirm second scan did NOT duplicate API rows
    api_row_count = (await db_session.execute(select(func.count(APIInventory.id)))).scalar_one()
    assert api_row_count == all_apis["total"]

    # 10. Phase 3: Verify Technologies & CPE Normalization endpoint
    tech_resp = await api_client.get("/api/v1/technologies", params={"org_id": org_id})
    assert tech_resp.status_code == 200
    tech_body = tech_resp.json()
    assert tech_body["total"] >= 10
    product_names = {t["product_name"] for t in tech_body["items"]}
    assert {"nginx", "Apache HTTP Server", "PHP", "Express", "jQuery"}.issubset(product_names)

    nginx_tech = next(t for t in tech_body["items"] if t["product_name"] == "nginx")
    assert nginx_tech["normalized_cpe"] == "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"

    # 11. Phase 3: Verify Vulnerabilities filtering (KEV, EPSS, AI verdicts)
    vulns_resp = await api_client.get("/api/v1/vulnerabilities", params={"org_id": org_id})
    assert vulns_resp.status_code == 200
    vulns_body = vulns_resp.json()
    assert vulns_body["total"] >= 10
    assert vulns_body["cisa_kev_count"] >= 2
    assert vulns_body["likely_exploitable_count"] >= 2
    assert vulns_body["false_positive_count"] >= 4
    assert vulns_body["mitigated_by_waf_count"] >= 1

    # Filter by is_cisa_kev=true and min_epss=0.9
    kev_resp = await api_client.get(
        "/api/v1/vulnerabilities",
        params={"org_id": org_id, "is_cisa_kev": "true", "min_epss": 0.9},
    )
    assert kev_resp.status_code == 200
    assert kev_resp.json()["total"] >= 2
    for v in kev_resp.json()["items"]:
        assert v["is_cisa_kev"] is True
        assert v["epss_score"] >= 0.9
        assert len(v["ai_reasoning"]) >= 10
        assert len(v["remediation_steps"]) >= 10

    # 12. Phase 3: Verify Triage Funnel endpoint proves noise reduction
    funnel_resp = await api_client.get(f"/api/v1/vulnerabilities/triage-funnel/{scan_id}")
    assert funnel_resp.status_code == 200
    funnel = funnel_resp.json()
    assert funnel["raw_cves_matched"] >= 10
    assert funnel["after_cpe_norm"] <= funnel["raw_cves_matched"]
    assert funnel["after_epss_kev"] <= funnel["after_cpe_norm"]
    assert funnel["verified_actionable"] < funnel["raw_cves_matched"]
    assert funnel["noise_reduction_pct"] >= 40.0
    assert len(funnel["stage_explanations"]) == 4

    # 13. Phase 4: Verify Attack Surface Graph & Supply Chain endpoints
    graph_resp = await api_client.get(f"/api/v1/graph/{org_id}")
    assert graph_resp.status_code == 200
    graph_body = graph_resp.json()
    assert graph_body["backend"] == "networkx"
    assert graph_body["stats"]["total_nodes"] >= 25
    assert graph_body["stats"]["total_edges"] >= 30
    assert graph_body["stats"]["third_party_vendors"] >= 4
    assert graph_body["stats"]["fourth_party_vendors"] >= 2

    # 14. Phase 4: Simulate What-If Breach on 4th-Party cdnjs.cloudflare.com
    sim_resp = await api_client.post(
        f"/api/v1/graph/{org_id}/simulate-breach",
        json={"vendor_or_node_id": "cdnjs.cloudflare.com"},
    )
    assert sim_resp.status_code == 200
    sim = sim_resp.json()
    assert sim["simulated_entry_node"]["metadata"]["tier"] == "4th-Party"
    assert sim["blast_radius_summary"]["impacted_third_party_count"] >= 1
    assert sim["blast_radius_summary"]["impacted_production_asset_count"] >= 2
    assert "netbanking.aubank.in" in sim["blast_radius_summary"]["impacted_assets"]
    assert "aubank.in" in sim["blast_radius_summary"]["impacted_assets"]
    assert len(sim["attack_paths"]) >= 2
    assert len(sim["remediation_playbook"]) >= 2

    # 15. Phase 4: Verify B-RISC Prioritized Risks endpoint
    risk_resp = await api_client.get(
        "/api/v1/risk/prioritized",
        params={"org_id": org_id, "limit": 20},
    )
    assert risk_resp.status_code == 200
    risk_body = risk_resp.json()
    assert risk_body["total"] >= 8
    scores = [item["brisc_score"] for item in risk_body["items"]]
    assert scores == sorted(scores, reverse=True)
    top_risk = risk_body["items"][0]
    assert top_risk["rank"] == 1
    assert set(top_risk["score_breakdown"]["factors"].keys()) == {
        "exploitability",
        "business_criticality",
        "exposure",
        "edge_waf_gap",
        "confidence",
    }

    # 16. Phase 4: Two-Scan Drift Diffing (Day-2 drift_demo scan vs baseline)
    scan3_resp = await api_client.post(
        "/api/v1/scans/start",
        json={
            "org_id": org_id,
            "mode": "snapshot_replay",
            "target_domains": ["aubank.in"],
            "snapshot_variant": "drift_demo",
        },
    )
    assert scan3_resp.status_code == 201
    scan3_id = scan3_resp.json()["id"]
    assert scan3_resp.json()["summary_json"]["drift_events_detected"] >= 5

    drift_resp = await api_client.get(
        f"/api/v1/drift/{org_id}",
        params={"scan_id": scan3_id},
    )
    assert drift_resp.status_code == 200
    drift_body = drift_resp.json()
    event_types = set(drift_body["counts_by_type"].keys())
    assert {
        "NEW_SHADOW_ASSET",
        "EXPOSED_NON_PROD",
        "TECH_VERSION_DRIFT",
        "CSP_WEAKENED",
        "NEW_THIRD_PARTY",
        "CERT_EXPIRING",
    }.issubset(event_types)

    # Manual diff re-run is idempotent and succeeds cleanly
    manual_diff_resp = await api_client.post(f"/api/v1/drift/{org_id}/diff")
    assert manual_diff_resp.status_code == 200
    assert manual_diff_resp.json()["total"] == drift_body["total"]
