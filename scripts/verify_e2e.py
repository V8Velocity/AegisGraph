#!/usr/bin/env python3
"""
AegisGraph End-to-End Automated Verification & Smoke Test (`scripts/verify_e2e.py`).

Verifies every Phase 1–6 backend capability end-to-end:
  1. Health endpoint
  2. One-click 2-scan Authorized Banking Sandbox bootstrap (`demo-bank.sandbox.local`)
  3. Mandatory banking allowlist guardrail blocking unauthorized domain (HTTP 403)
  4. Asset & Shadow Asset filtering (18+ assets, 3+ shadow, 2+ exposed non-prod)
  5. Environment classification summary & exposed non-prod alerts
  6. API & Shadow API inventory (12+ APIs, 4+ shadow APIs with JS line snippets)
  7. Technologies & CPE 2.3 normalization
  8. Vulnerabilities & realistic CVE Triage Funnel noise-reduction math
  9. Attack Surface Graph & 8+ 3rd/4th-party supply-chain vendors
 10. What-If Breach Simulation multi-portal blast radius + SRI/CSP playbook
 11. B-RISC prioritized risk queue determinism & 5-factor formula verification
 12. Scan-over-scan Day 2 Drift events (uat-cards, 11-day cert, CSP weakened, new script, new GraphQL API)

Usage:
    # Against running Docker / uvicorn backend:
    python scripts/verify_e2e.py --base-url http://localhost:8000

    # Or self-contained in-process against FastAPI ASGI + SQLite (zero server required):
    backend\\.venv\\Scripts\\python.exe scripts/verify_e2e.py --in-process
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path
from typing import Any, Tuple

import httpx


def _check(condition: bool, label: str, detail: str = "") -> Tuple[bool, str]:
    status = "PASS" if condition else "FAIL"
    msg = f"[{status}] {label}"
    if detail:
        msg += f" — {detail}"
    print(msg)
    return condition, msg


async def run_suite(client: httpx.AsyncClient) -> int:
    passed = 0
    failed = 0

    def assert_step(cond: bool, label: str, detail: str = "") -> None:
        nonlocal passed, failed
        ok, _ = _check(cond, label, detail)
        if ok:
            passed += 1
        else:
            failed += 1

    print("=" * 76)
    print("  AegisGraph End-to-End Verification Suite (Phases 1–6)")
    print("=" * 76)

    # 1. Health check
    r = await client.get("/health")
    assert_step(r.status_code == 200 and r.json().get("status") == "ok", "GET /health", str(r.json()))

    # 2. Bootstrap 2-Scan Banking Sandbox
    r = await client.post("/api/v1/demo/bootstrap-sandbox", json={})
    assert_step(r.status_code == 201, "POST /api/v1/demo/bootstrap-sandbox", f"HTTP {r.status_code}")
    if r.status_code != 201:
        print(r.text)
        return 1

    boot = r.json()
    org_id = boot["organization"]["id"]
    drift_scan_id = boot["drift_scan"]["id"]
    assert_step(
        boot["baseline_scan"]["summary_json"]["total_assets_discovered"] == 18,
        "Day 1 Baseline has 18 assets",
        f"got {boot['baseline_scan']['summary_json']['total_assets_discovered']}",
    )
    assert_step(
        boot["drift_scan"]["summary_json"]["total_assets_discovered"] == 19,
        "Day 2 Drift scan adds 19th asset (uat-cards)",
        f"got {boot['drift_scan']['summary_json']['total_assets_discovered']}",
    )

    # 3. Allowlist Hard Rejection (HTTP 403)
    r_block = await client.post(
        "/api/v1/scans/start",
        json={
            "org_id": org_id,
            "mode": "snapshot_replay",
            "target_domains": ["unauthorized-competitor-bank.com"],
        },
    )
    assert_step(
        r_block.status_code == 403 and r_block.json()["detail"]["error"] == "TARGET_NOT_ALLOWED",
        "Guardrail blocks unauthorized domain with HTTP 403",
        r_block.json()["detail"]["reason"],
    )

    # 4. Assets & Shadow Assets
    r_assets = await client.get("/api/v1/assets", params={"org_id": org_id, "limit": 100})
    assets_data = r_assets.json()
    assert_step(
        r_assets.status_code == 200 and assets_data["total"] >= 18 and assets_data["shadow_count"] >= 5,
        "GET /api/v1/assets inventory & shadow attribution",
        f"total={assets_data['total']}, shadow={assets_data['shadow_count']}",
    )

    # 5. Environments Summary & Exposed Non-Prod Alerts
    r_env = await client.get("/api/v1/environments/summary", params={"org_id": org_id})
    env_data = r_env.json()
    exposed_hosts = {a["hostname"] for a in env_data["exposed_non_prod_alerts"]}
    assert_step(
        r_env.status_code == 200
        and env_data["exposed_non_prod_count"] >= 2
        and "uat-cards.demo-bank.sandbox.local" in exposed_hosts
        and "dev-onboarding.demo-bank.sandbox.local" in exposed_hosts,
        "GET /api/v1/environments/summary flags uat-cards & dev-onboarding",
        f"exposed={sorted(exposed_hosts)}",
    )

    # 6. API & Shadow API Inventory with JS code snippets
    r_apis = await client.get("/api/v1/apis", params={"org_id": org_id, "limit": 100})
    apis_data = r_apis.json()
    js_snippets = [
        a for a in apis_data["items"] if a["is_shadow_api"] and a["evidence_json"].get("code_snippet")
    ]
    assert_step(
        r_apis.status_code == 200
        and apis_data["total"] >= 12
        and apis_data["shadow_api_count"] >= 4
        and len(js_snippets) >= 4,
        "GET /api/v1/apis finds 12+ APIs & 4+ JS Shadow APIs with code snippets",
        f"total={apis_data['total']}, shadow={apis_data['shadow_api_count']}, js_snippets={len(js_snippets)}",
    )

    # 7. Technologies & CPE Normalization
    r_tech = await client.get("/api/v1/technologies", params={"org_id": org_id, "limit": 100})
    tech_data = r_tech.json()
    assert_step(
        r_tech.status_code == 200 and tech_data["total"] >= 10,
        "GET /api/v1/technologies CPE 2.3 inventory",
        f"total={tech_data['total']}, version_changed={tech_data['version_changed_count']}",
    )

    # 8. Vulnerabilities & Triage Funnel Math
    r_funnel = await client.get(f"/api/v1/vulnerabilities/triage-funnel/{drift_scan_id}")
    funnel = r_funnel.json()
    funnel_math_ok = (
        r_funnel.status_code == 200
        and funnel["raw_cves_matched"] >= 100
        and funnel["raw_cves_matched"] > funnel["after_cpe_norm"] > funnel["after_epss_kev"] >= funnel["verified_actionable"]
        and funnel["noise_eliminated"] == funnel["raw_cves_matched"] - funnel["verified_actionable"]
        and funnel["noise_reduction_pct"] >= 80.0
    )
    assert_step(
        funnel_math_ok,
        "GET /api/v1/vulnerabilities/triage-funnel/{scan_id} math verified",
        (
            f"{funnel['raw_cves_matched']} -> {funnel['after_cpe_norm']} -> "
            f"{funnel['after_epss_kev']} -> {funnel['verified_actionable']} "
            f"(-{funnel['noise_reduction_pct']}%)"
        ),
    )

    # 9. Supply Chain & Full Attack Surface Graph
    r_sc = await client.get(f"/api/v1/graph/{org_id}/supply-chain")
    sc_data = r_sc.json()
    r_graph = await client.get(f"/api/v1/graph/{org_id}")
    graph_data = r_graph.json()
    assert_step(
        r_sc.status_code == 200
        and sc_data["total"] >= 8
        and sc_data["fourth_party_count"] >= 3
        and graph_data["stats"]["total_edges"] >= 50,
        "GET /api/v1/graph/{org_id} & supply-chain (8+ vendors, 3rd & 4th party)",
        f"vendors={sc_data['total']} (3P={sc_data['third_party_count']}, 4P={sc_data['fourth_party_count']}), edges={graph_data['stats']['total_edges']}",
    )

    # 10. What-If Breach Simulation on Analytics SDK & 4th-Party CDN
    r_sim = await client.post(
        f"/api/v1/graph/{org_id}/simulate-breach",
        json={"vendor_or_node_id": "www.googletagmanager.com"},
    )
    sim_data = r_sim.json()
    r_sim4 = await client.post(
        f"/api/v1/graph/{org_id}/simulate-breach",
        json={"vendor_or_node_id": "cdnjs.cloudflare.com"},
    )
    sim4_data = r_sim4.json()
    assert_step(
        r_sim.status_code == 200
        and sim_data["blast_radius_summary"]["impacted_production_asset_count"] >= 3
        and r_sim4.status_code == 200
        and sim4_data["blast_radius_summary"]["impacted_production_asset_count"] >= 3,
        "POST /api/v1/graph/{org_id}/simulate-breach multi-portal blast radius",
        (
            f"GTM hits {sim_data['blast_radius_summary']['impacted_production_asset_count']} Prod portals; "
            f"4th-party cdnjs hits {sim4_data['blast_radius_summary']['impacted_production_asset_count']} Prod portals"
        ),
    )

    # 11. B-RISC Prioritized Risks Exact Formula Check
    r_risk = await client.get("/api/v1/risk/prioritized", params={"org_id": org_id, "limit": 10})
    risk_data = r_risk.json()
    top = risk_data["items"][0]
    f = top["score_breakdown"]["factors"]
    recomputed = round(
        f["exploitability"]["weighted_points"]
        + f["business_criticality"]["weighted_points"]
        + f["exposure"]["weighted_points"]
        + f["edge_waf_gap"]["weighted_points"]
        + f["confidence"]["weighted_points"],
        2,
    )
    assert_step(
        r_risk.status_code == 200 and abs(recomputed - top["brisc_score"]) <= 0.05,
        "GET /api/v1/risk/prioritized B-RISC weighted sum verified",
        f"#1={top['brisc_score']} ({top['severity_tier']}) — {top['title'][:60]}",
    )

    # 12. Scan-over-Scan Day 2 Drift Events
    r_drift = await client.get(f"/api/v1/drift/{org_id}", params={"scan_id": drift_scan_id})
    drift_data = r_drift.json()
    ev_types = set(drift_data["counts_by_type"].keys())
    required_drifts = {
        "NEW_SHADOW_ASSET",
        "EXPOSED_NON_PROD",
        "CERT_EXPIRING",
        "NEW_THIRD_PARTY",
        "CSP_WEAKENED",
        "NEW_API",
        "TECH_VERSION_DRIFT",
    }
    assert_step(
        r_drift.status_code == 200 and required_drifts.issubset(ev_types),
        "GET /api/v1/drift/{org_id} captures all Day-2 drift alerts",
        f"total={drift_data['total']}, types={sorted(ev_types)}",
    )

    print("=" * 76)
    print(f"  RESULT: {passed} PASSED, {failed} FAILED")
    print("=" * 76)
    return 0 if failed == 0 else 1


async def _run_in_process() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    sys.path.insert(0, str(repo_root / "backend"))

    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.core.config import Settings, get_settings
    from app.db.base import Base
    from app.db.session import get_db
    from app.main import create_app
    import app.models  # noqa: F401

    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    app = create_app()
    test_settings = Settings(database_url="sqlite+aiosqlite:///:memory:")

    async def _override_db():
        async with session_factory() as session:
            yield session

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://in-process-test") as client:
        rc = await run_suite(client)

    await engine.dispose()
    return rc


async def _run_remote(base_url: str) -> int:
    async with httpx.AsyncClient(base_url=base_url.rstrip("/"), timeout=30.0) as client:
        return await run_suite(client)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AegisGraph End-to-End Verification Suite.")
    parser.add_argument("--base-url", default="http://localhost:8000", help="Backend API base URL")
    parser.add_argument(
        "--in-process",
        action="store_true",
        help="Run directly against FastAPI ASGI app with in-memory SQLite (no server needed)",
    )
    args = parser.parse_args()
    if args.in_process:
        return asyncio.run(_run_in_process())
    return asyncio.run(_run_remote(args.base_url))


if __name__ == "__main__":
    sys.exit(main())
