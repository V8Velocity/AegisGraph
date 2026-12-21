#!/usr/bin/env python3
"""
AegisGraph Controlled Evaluation Benchmark CLI (`scripts/run_benchmark.py`).

Reproducibly compares **Naive Rule-Based Baseline** vs. **AegisGraph Multi-Signal AI Engine**
over `backend/app/fixtures/benchmark_ground_truth.json` plus live operational telemetry
from an in-process banking sandbox bootstrap.

Usage:
    backend\\.venv\\Scripts\\python.exe scripts/run_benchmark.py
    backend\\.venv\\Scripts\\python.exe scripts/run_benchmark.py --json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "backend"))


async def _run_benchmark(as_json: bool) -> int:
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from app.core.config import Settings
    from app.core.guardrails import ScanMode
    from app.db.base import Base
    from app.fixtures.au_sandbox_demo import SANDBOX_ORGANIZATION_SPEC
    from app.models.organization import Organization
    import app.models  # noqa: F401
    from app.services.discovery.orchestrator import DiscoveryOrchestrator
    from app.services.evaluation.benchmark import EvaluationBenchmarkEngine

    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    session_factory = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)

    settings = Settings(database_url="sqlite+aiosqlite:///:memory:")

    async with session_factory() as db:
        spec = SANDBOX_ORGANIZATION_SPEC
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

        orch = DiscoveryOrchestrator(db, settings=settings)
        await orch.run_scan(
            org,
            mode=ScanMode.SNAPSHOT_REPLAY,
            target_domains=org.primary_domains,
            snapshot_variant="day1_baseline",
        )
        await orch.run_scan(
            org,
            mode=ScanMode.SNAPSHOT_REPLAY,
            target_domains=org.primary_domains,
            snapshot_variant="day2_drift",
        )

        bench = EvaluationBenchmarkEngine(db, settings=settings)
        result = await bench.run(org_id=org.id, org_name=org.name)

    await engine.dispose()

    if as_json:
        print(json.dumps(result, indent=2, default=str))
        return 0

    print("=" * 84)
    print(f"  AegisGraph Controlled Evaluation Benchmark ({result['dataset_version']})")
    print(f"  Organization: {result['org_name']}")
    print("=" * 84)
    for cat in result["categories"]:
        print(f"\n{cat['title']}")
        print("-" * 84)
        print(f"{'Metric':<44} {'Baseline':>12} {'AegisGraph':>12} {'Delta':>12}")
        print("-" * 84)
        for m in cat["metrics"]:
            unit = m["unit"]
            b_str = f"{m['baseline_value']}{unit}"
            a_str = f"{m['aegisgraph_value']}{unit}"
            sign = "+" if m["delta"] > 0 else ""
            d_str = f"{sign}{m['delta']}{unit}"
            print(f"{m['label']:<44} {b_str:>12} {a_str:>12} {d_str:>12}")

    cal = result["confidence_calibration"]
    print("\nConfidence Calibration Summary")
    print("-" * 84)
    print(f"Overall CVE Triage Accuracy: {cal['overall_accuracy_pct']}%")
    for b in cal["buckets"]:
        acc = f"{b['accuracy_pct']}%" if b["accuracy_pct"] is not None else "N/A"
        print(f"  - {b['bucket']:<20} samples={b['sample_count']:<4} accuracy={acc}")
    print("=" * 84)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run AegisGraph AI-vs-Baseline Evaluation Benchmark.")
    parser.add_argument("--json", action="store_true", help="Print structured JSON output.")
    args = parser.parse_args()
    return asyncio.run(_run_benchmark(as_json=args.json))


if __name__ == "__main__":
    sys.exit(main())
