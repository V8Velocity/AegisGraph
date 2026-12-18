"""Unit tests for Phase 4 B-RISC Risk Prioritization & Scan-Diff Drift Engine."""

from __future__ import annotations

import pytest

from app.models.drift_event import DriftEventType
from app.services.monitoring.drift_engine import compute_snapshot_diffs
from app.services.risk.brisc_scorer import compute_brisc_score


def test_brisc_formula_determinism_and_exact_weighted_sum() -> None:
    # Exact worked formula check:
    # 0.25(90) + 0.25(96) + 0.20(80) + 0.15(88) + 0.15(92)
    # = 22.50 + 24.00 + 16.00 + 13.20 + 13.80 = 89.50 (Critical)
    res1 = compute_brisc_score(
        exploitability=90.0,
        exploitability_reason="CISA KEV + high EPSS",
        business_criticality=96.0,
        business_criticality_reason="Production NetBanking portal",
        exposure=80.0,
        exposure_reason="Publicly reachable + shadow API",
        edge_waf_gap=88.0,
        edge_waf_gap_reason="No WAF detected",
        confidence=92.0,
        confidence_reason="High AI & attribution confidence",
    )
    res2 = compute_brisc_score(
        exploitability=90.0,
        exploitability_reason="CISA KEV + high EPSS",
        business_criticality=96.0,
        business_criticality_reason="Production NetBanking portal",
        exposure=80.0,
        exposure_reason="Publicly reachable + shadow API",
        edge_waf_gap=88.0,
        edge_waf_gap_reason="No WAF detected",
        confidence=92.0,
        confidence_reason="High AI & attribution confidence",
    )

    assert res1.brisc_score == pytest.approx(89.5, abs=0.01)
    assert res1.brisc_score == res2.brisc_score
    assert res1.severity_tier == "Critical"
    factors = res1.breakdown["factors"]
    assert factors["exploitability"]["weighted_points"] == pytest.approx(22.5)
    assert factors["business_criticality"]["weighted_points"] == pytest.approx(24.0)
    assert factors["exposure"]["weighted_points"] == pytest.approx(16.0)
    assert factors["edge_waf_gap"]["weighted_points"] == pytest.approx(13.2)
    assert factors["confidence"]["weighted_points"] == pytest.approx(13.8)

    # Low risk check
    low = compute_brisc_score(
        exploitability=20.0,
        exploitability_reason="Low",
        business_criticality=40.0,
        business_criticality_reason="Low",
        exposure=30.0,
        exposure_reason="Low",
        edge_waf_gap=20.0,
        edge_waf_gap_reason="WAF active",
        confidence=50.0,
        confidence_reason="Medium",
    )
    # 5 + 10 + 6 + 3 + 7.5 = 31.5 (Low)
    assert low.brisc_score == pytest.approx(31.5, abs=0.01)
    assert low.severity_tier == "Low"


def test_drift_engine_detects_all_nine_drift_event_categories() -> None:
    prev_snapshots = {
        "netbanking.aubank.in": {
            "hostname": "netbanking.aubank.in",
            "asset_type": "portal",
            "environment": "Production",
            "is_shadow": False,
            "is_exposed_non_prod": False,
            "cdn_waf": "Akamai",
            "csp_header": "default-src 'self'; script-src 'self'",
            "tls_metadata": {"days_to_expiry": 45, "not_after": "2027-02-01"},
            "technologies": [{"product_name": "nginx", "raw_version": "1.18.0 (Ubuntu)"}],
            "apis": [{"endpoint_url": "https://netbanking.aubank.in/api/v1/login", "is_shadow_api": False}],
            "actionable_cves": [],
            "third_parties": [{"domain": "wchat.freshchat.com", "vendor_name": "Freshchat", "tier": "3rd-Party"}],
        }
    }

    curr_snapshots = {
        "netbanking.aubank.in": {
            "hostname": "netbanking.aubank.in",
            "asset_type": "portal",
            "environment": "Production",
            "is_shadow": False,
            "is_exposed_non_prod": False,
            "cdn_waf": "Akamai",
            # CSP weakened with unsafe-inline + *
            "csp_header": "default-src 'self'; script-src 'self' 'unsafe-inline' *",
            # Cert crossed below 30-day threshold
            "tls_metadata": {"days_to_expiry": 14, "not_after": "2026-12-30"},
            # Tech version drifted
            "technologies": [{"product_name": "nginx", "raw_version": "1.20.1 (Ubuntu)"}],
            # New shadow API added
            "apis": [
                {"endpoint_url": "https://netbanking.aubank.in/api/v1/login", "is_shadow_api": False},
                {"endpoint_url": "https://netbanking.aubank.in/api/v2/debug", "is_shadow_api": True},
            ],
            # New actionable CVE
            "actionable_cves": [
                {"cve_id": "CVE-2023-44487", "ai_verdict": "Likely Exploitable", "is_cisa_kev": True}
            ],
            # New 3rd-party injected
            "third_parties": [
                {"domain": "wchat.freshchat.com", "vendor_name": "Freshchat", "tier": "3rd-Party"},
                {"domain": "cdn.segment.com", "vendor_name": "Twilio Segment", "tier": "3rd-Party"},
            ],
        },
        # Newly discovered known asset
        "status.aubank.in": {
            "hostname": "status.aubank.in",
            "asset_type": "subdomain",
            "environment": "Production",
            "is_shadow": False,
            "is_exposed_non_prod": False,
        },
        # Newly discovered shadow + exposed non-prod QA portal
        "qa-upi.aubank.in": {
            "hostname": "qa-upi.aubank.in",
            "asset_type": "portal",
            "environment": "QA",
            "is_shadow": True,
            "is_exposed_non_prod": True,
            "cdn_waf": None,
        },
    }

    events = compute_snapshot_diffs(
        previous_by_host=prev_snapshots,
        current_by_host=curr_snapshots,
        cert_warning_days=30,
        is_baseline_first_scan=False,
    )
    detected_types = {ev["event_type"] for ev in events}

    expected_all = {
        DriftEventType.NEW_ASSET.value,
        DriftEventType.NEW_SHADOW_ASSET.value,
        DriftEventType.EXPOSED_NON_PROD.value,
        DriftEventType.NEW_API.value,
        DriftEventType.TECH_VERSION_DRIFT.value,
        DriftEventType.NEW_CVE.value,
        DriftEventType.CERT_EXPIRING.value,
        DriftEventType.NEW_THIRD_PARTY.value,
        DriftEventType.CSP_WEAKENED.value,
    }
    assert expected_all == detected_types
