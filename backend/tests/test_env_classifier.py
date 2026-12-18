"""Unit tests for Phase 2 Environment Classification Engine."""

from __future__ import annotations

from app.models.asset import AssetEnvironment
from app.services.classification.env_classifier import (
    EnvironmentClassifier,
    detect_non_prod_hostname_env,
)


def test_classify_production_bank_portal() -> None:
    classifier = EnvironmentClassifier(
        primary_domains=["aubank.in"],
        expected_tls_orgs=["AU Small Finance Bank Limited"],
    )
    res = classifier.classify(
        hostname="netbanking.aubank.in",
        final_url="https://netbanking.aubank.in/au0101/",
        ip_addresses=["203.112.144.20"],
        tls_metadata={
            "subject_cn": "netbanking.aubank.in",
            "subject_org": "AU Small Finance Bank Limited",
            "issuer_org": "DigiCert Inc",
            "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2027-01-01T00:00:00+00:00",
            "chain_verified": True,
            "sans": ["netbanking.aubank.in", "aubank.in"],
        },
        http_status=200,
        cdn_waf="Akamai",
    )

    assert res.environment == AssetEnvironment.PRODUCTION.value
    assert res.env_confidence >= 0.85
    assert res.is_exposed_non_prod is False
    assert len(res.env_evidence_json) >= 2


def test_classify_exposed_uat_portal_with_headers_robots_and_dom() -> None:
    classifier = EnvironmentClassifier(
        primary_domains=["aubank.in"],
        expected_tls_orgs=["AU Small Finance Bank Limited"],
    )
    res = classifier.classify(
        hostname="uat-cards.aubank.in",
        final_url="https://uat-cards.aubank.in/login",
        ip_addresses=["13.126.44.91"],
        tls_metadata={
            "subject_cn": "uat-cards.aubank.in",
            "subject_org": None,
            "issuer_org": "Let's Encrypt",
            "not_before": "2026-10-04T00:00:00+00:00",
            "not_after": "2027-01-02T00:00:00+00:00",
            "chain_verified": True,
            "sans": ["uat-cards.aubank.in", "cards-staging.aubank.in"],
        },
        http_status=200,
        response_headers={"X-Robots-Tag": "noindex, nofollow", "X-Environment": "uat"},
        page_title="AU Credit Cards UAT Portal - Sign In",
        html_body="<div class='banner'>UAT Environment — Do Not Use Real Credentials</div>",
        robots_txt="User-agent: *\nDisallow: /\n",
        cdn_waf=None,
    )

    assert res.environment == AssetEnvironment.UAT.value
    assert res.env_confidence >= 0.90
    assert res.is_exposed_non_prod is True
    features = {ev["feature"] for ev in res.env_evidence_json}
    assert "hostname_uat_token" in features
    assert "http_x_robots_noindex" in features
    assert "robots_txt_disallow_all" in features
    assert "exposed_non_prod_alert" in features


def test_classify_qa_dev_testing_and_sandbox_variants() -> None:
    classifier = EnvironmentClassifier(primary_domains=["aubank.in"])

    qa_res = classifier.classify(
        hostname="qa-payments.aubank.in",
        ip_addresses=["52.66.10.10"],
        http_status=200,
    )
    assert qa_res.environment == AssetEnvironment.QA.value
    assert qa_res.is_exposed_non_prod is True

    dev_res = classifier.classify(
        hostname="dev-portal.aubank.in",
        ip_addresses=["52.66.10.11"],
        tls_metadata={"chain_verified": False, "subject_cn": "dev-portal.aubank.in", "issuer_cn": "dev-portal.aubank.in"},
        response_headers={"X-Debug-Token": "abc123"},
        http_status=200,
    )
    assert dev_res.environment == AssetEnvironment.DEVELOPMENT.value
    assert dev_res.is_exposed_non_prod is True

    test_res = classifier.classify(
        hostname="beta-onboarding.aubank.in",
        ip_addresses=["52.66.10.12"],
        tls_metadata={"issuer_cn": "(STAGING) Pretend Pear X1", "issuer_org": "Let's Encrypt"},
        http_status=200,
    )
    assert test_res.environment == AssetEnvironment.TESTING.value
    assert test_res.is_exposed_non_prod is True

    sandbox_res = classifier.classify(
        hostname="sandbox-openbanking.aubank.in",
        ip_addresses=["52.66.10.13"],
        html_body="<h1>AU Bank Developer Sandbox</h1>",
        http_status=200,
    )
    assert sandbox_res.environment == AssetEnvironment.SANDBOX.value
    assert sandbox_res.is_exposed_non_prod is True


def test_unknown_fallback_and_non_prod_hostname_helper() -> None:
    classifier = EnvironmentClassifier(primary_domains=["aubank.in"])
    unknown = classifier.classify(hostname="x94k2.aubank.in")
    assert unknown.environment == AssetEnvironment.UNKNOWN.value
    assert unknown.env_confidence == 0.0
    assert unknown.is_exposed_non_prod is False

    # Word-boundary protection: 'device.aubank.in' must NOT trigger 'dev'
    assert detect_non_prod_hostname_env("device.aubank.in") is None
    assert detect_non_prod_hostname_env("uat-api.aubank.in") == AssetEnvironment.UAT.value
    assert detect_non_prod_hostname_env("sandbox.aubank.in") == AssetEnvironment.SANDBOX.value
