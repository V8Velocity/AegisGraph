#!/usr/bin/env python3
"""
AegisGraph One-Click Demo Seeder CLI (`scripts/seed_demo.py`).

Bootstraps the strictly fictionalized Authorized Banking Sandbox
(`demo-bank.sandbox.local`) with two chronological scans (Day 1 Baseline + Day 2 Drift)
against a running AegisGraph FastAPI backend.

Usage:
    python scripts/seed_demo.py
    python scripts/seed_demo.py --base-url http://localhost:8000
"""

from __future__ import annotations

import argparse
import sys
import urllib.error
import urllib.request
import json


def _request_json(url: str, method: str = "GET", payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    req = urllib.request.Request(
        url,
        data=data,
        method=method,
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description="Seed AegisGraph 2-Scan Banking Sandbox Demo.")
    parser.add_argument(
        "--base-url",
        default="http://localhost:8000",
        help="Base URL of AegisGraph FastAPI backend (default: http://localhost:8000)",
    )
    args = parser.parse_args()
    base = args.base_url.rstrip("/")

    print("=" * 72)
    print("  AegisGraph — Authorized Banking Sandbox Seeder (2-Scan Drift Demo)")
    print("=" * 72)

    try:
        health = _request_json(f"{base}/health")
        print(f"[OK] Backend healthy: {health.get('service')} (phase={health.get('phase')})")
    except Exception as exc:  # noqa: BLE001
        print(f"[ERROR] Could not reach backend at {base}/health: {exc}")
        print("        Start the stack first with: docker compose up --build -d")
        return 1

    try:
        result = _request_json(f"{base}/api/v1/demo/bootstrap-sandbox", method="POST", payload={})
    except urllib.error.HTTPError as exc:
        print(f"[ERROR] Bootstrap failed with HTTP {exc.code}: {exc.read().decode('utf-8', 'ignore')}")
        return 1

    org = result["organization"]
    org_id = org["id"]
    highlights = result["highlights"]
    funnel = highlights.get("triage_funnel") or {}

    print(f"\n[OK] Organization: {org['name']} (id={org_id})")
    print(f"     Scope       : {', '.join(org['allowed_scope'])}")
    print(f"     Day 1 Scan  : {result['baseline_scan']['id']} (18 baseline assets)")
    print(f"     Day 2 Scan  : {result['drift_scan']['id']} ({highlights.get('total_assets_day2')} assets)")
    print(f"     Shadow      : {highlights.get('shadow_assets_detected')} shadow assets | {highlights.get('exposed_non_prod_count')} exposed non-prod")
    print(f"     APIs        : {highlights.get('total_apis_discovered')} total ({highlights.get('shadow_apis_detected')} undocumented shadow APIs)")
    print(f"     Supply Chain: {highlights.get('third_party_vendors')} 3rd-party | {highlights.get('fourth_party_vendors')} 4th-party vendors")
    print(f"     Drift Alerts: {highlights.get('drift_events_detected')} Day-2 drift events detected")
    if funnel:
        print(
            f"     CVE Funnel  : {funnel.get('raw_cves_matched')} raw -> "
            f"{funnel.get('after_cpe_norm')} CPE -> {funnel.get('after_epss_kev')} EPSS/KEV -> "
            f"{funnel.get('verified_actionable')} verified actionable "
            f"(-{funnel.get('noise_reduction_pct')}% noise eliminated!)"
        )

    # Preview top 3 B-RISC risks
    risks = _request_json(f"{base}/api/v1/risk/prioritized?org_id={org_id}&limit=3")
    print("\nTop 3 B-RISC Priorities:")
    for item in risks.get("items", []):
        print(f"  #{item['rank']:02d} [B-RISC {item['brisc_score']:5.1f} | {item['severity_tier']:8s}] {item['title']}")

    # Preview 4th-party breach simulation
    sim = _request_json(
        f"{base}/api/v1/graph/{org_id}/simulate-breach",
        method="POST",
        payload={"vendor_or_node_id": "cdnjs.cloudflare.com"},
    )
    br = sim["blast_radius_summary"]
    print(
        f"\n4th-Party Breach Simulation (cdnjs.cloudflare.com): "
        f"{br['impacted_production_asset_count']} Production portals & "
        f"{br['impacted_api_count']} APIs impacted."
    )
    print("\nOpen the UI at: http://localhost:3000")
    print("Swagger docs  : http://localhost:8000/docs")
    return 0


if __name__ == "__main__":
    sys.exit(main())
