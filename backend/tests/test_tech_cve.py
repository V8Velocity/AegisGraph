"""Unit tests for Phase 3 Tech Fingerprinting, CPE Normalization, Threat Feeds & AI CVE Judge."""

from __future__ import annotations

import json

import httpx
import pytest

from app.core.config import Settings
from app.core.guardrails import ScanMode
from app.models.technology import TechCategory
from app.models.vulnerability import AIVerdict
from app.services.tech_cve.cpe_normalizer import normalize_to_cpe
from app.services.tech_cve.cve_judge import TwoStageCVEJudge
from app.services.tech_cve.tech_fingerprinter import (
    detect_version_change,
    fingerprint_technologies,
)
from app.services.tech_cve.threat_feeds import ThreatFeedService
from app.services.tech_cve.types import (
    AssetContextForJudge,
    CVERecord,
    DetectedTechnology,
    TriageFunnelMetrics,
)


def test_cpe_normalizer_handles_ubuntu_banners_and_fuzzy_fallback() -> None:
    nginx = normalize_to_cpe("nginx/1.18.0 (Ubuntu)")
    assert nginx.cpe_uri == "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*"
    assert nginx.clean_version == "1.18.0"
    assert nginx.os_backport_distro == "Ubuntu"
    assert nginx.match_method == "exact_map"

    apache = normalize_to_cpe("Apache HTTP Server", "2.4.52 (Ubuntu)")
    assert apache.cpe_uri == "cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*"
    assert apache.os_backport_distro == "Ubuntu"

    php = normalize_to_cpe("PHP/7.4.33")
    assert php.cpe_uri == "cpe:2.3:a:php:php:7.4.33:*:*:*:*:*:*:*"

    # Fuzzy match (slight typo "ngnix")
    fuzzy = normalize_to_cpe("ngnix/1.24.0")
    assert fuzzy.vendor == "f5"
    assert fuzzy.product == "nginx"
    assert fuzzy.match_method == "fuzzy_map"

    # Unknown custom library produces sanitized CPE 2.3
    custom = normalize_to_cpe("AegisCustomGateway/2.1")
    assert custom.cpe_uri == "cpe:2.3:a:aegiscustomgateway:aegiscustomgateway:2.1:*:*:*:*:*:*:*"


def test_tech_fingerprinter_and_version_drift_detection() -> None:
    techs = fingerprint_technologies(
        server_header="Apache/2.4.52 (Ubuntu)",
        x_powered_by="PHP/7.4.33",
        response_headers={"Set-Cookie": "PHPSESSID=abc; HttpOnly"},
        html_body='<html><head><meta name="generator" content="WordPress 6.4.2"></head></html>',
        script_urls=["https://aubank.in/static/jquery-3.5.1.min.js"],
        cdn_waf="Akamai",
    )
    by_name = {t.product_name: t for t in techs}

    assert "Apache HTTP Server" in by_name
    assert by_name["Apache HTTP Server"].normalized_cpe == "cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*"
    assert by_name["Apache HTTP Server"].os_backport_distro == "Ubuntu"
    assert "Ubuntu" in by_name
    assert by_name["Ubuntu"].category == TechCategory.OS.value
    assert "PHP" in by_name
    assert by_name["PHP"].raw_version == "7.4.33"
    assert "jQuery" in by_name
    assert by_name["jQuery"].raw_version == "3.5.1"
    assert "WordPress" in by_name
    assert by_name["WordPress"].category == TechCategory.CMS.value

    assert detect_version_change("1.18.0", "1.24.0") is True
    assert detect_version_change("1.18.0", "1.18.0") is False
    assert detect_version_change(None, "1.18.0") is False


@pytest.mark.asyncio
async def test_threat_feeds_live_nvd_epss_kev_and_rate_limit_fallback() -> None:
    nvd_payload = {
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2023-44487",
                    "descriptions": [
                        {"lang": "en", "value": "HTTP/2 Rapid Reset denial of service vulnerability."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "cvssData": {
                                    "baseScore": 7.5,
                                    "baseSeverity": "HIGH",
                                    "attackVector": "NETWORK",
                                }
                            }
                        ]
                    },
                }
            }
        ]
    }
    epss_payload = {
        "data": [{"cve": "CVE-2023-44487", "epss": "0.9412", "percentile": "0.9985"}]
    }
    kev_payload = {"vulnerabilities": [{"cveID": "CVE-2023-44487"}]}

    def _handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "nvd.nist.gov" in url:
            return httpx.Response(200, content=json.dumps(nvd_payload))
        if "api.first.org" in url:
            return httpx.Response(200, content=json.dumps(epss_payload))
        if "cisa.gov" in url:
            return httpx.Response(200, content=json.dumps(kev_payload))
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as mock_client:
        service = ThreatFeedService(http_client=mock_client, use_redis=False)
        cves = await service.lookup_cves_for_cpe(
            "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
            mode=ScanMode.LIVE_PASSIVE,
        )

    assert len(cves) == 1
    assert cves[0].cve_id == "CVE-2023-44487"
    assert cves[0].cvss_score == 7.5
    assert cves[0].epss_score == pytest.approx(0.9412, abs=1e-4)
    assert cves[0].is_cisa_kev is True

    # Test automatic fallback when NVD throttles with HTTP 429
    def _throttle_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="Rate limited")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_throttle_handler)) as throttled:
        fallback_service = ThreatFeedService(http_client=throttled, use_redis=False)
        fallback_cves = await fallback_service.lookup_cves_for_cpe(
            "cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
            mode=ScanMode.LIVE_PASSIVE,
        )
    assert len(fallback_cves) >= 3
    assert any(c.cve_id == "CVE-2023-44487" and c.is_cisa_kev for c in fallback_cves)


@pytest.mark.asyncio
async def test_two_stage_ai_judge_backport_waf_and_pluggable_gemini_json() -> None:
    judge = TwoStageCVEJudge(
        settings=Settings(ai_judge_provider="deterministic_local")
    )
    funnel = TriageFunnelMetrics()

    nginx_ubuntu = DetectedTechnology(
        category=TechCategory.WEB_SERVER.value,
        product_name="nginx",
        raw_version="1.18.0 (Ubuntu)",
        normalized_cpe="cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*",
        confidence_score=0.95,
        evidence_json={"header": "Server", "raw_value": "nginx/1.18.0 (Ubuntu)"},
        os_backport_distro="Ubuntu",
    )

    # 1. OS-vendor backport CVE on Ubuntu -> Likely False Positive
    backport_cve = CVERecord(
        cve_id="CVE-2021-23017",
        cvss_score=7.7,
        cvss_severity="HIGH",
        epss_score=0.724,
        epss_percentile=0.984,
        is_cisa_kev=False,
        raw_description="Resolver bug backported in Ubuntu USN-4968-1.",
        matched_cpe=nginx_ubuntu.normalized_cpe or "",
        attack_vector="NETWORK",
        os_backport_applicable=True,
    )
    uat_ctx = AssetContextForJudge(
        hostname="uat-cards.aubank.in",
        environment="UAT",
        is_shadow=True,
        is_exposed_non_prod=True,
        cdn_waf=None,
        cloud_provider="AWS",
        detected_os_hints=["Ubuntu"],
    )
    res_fp = await judge.evaluate(
        tech=nginx_ubuntu, cve=backport_cve, ctx=uat_ctx, mode=ScanMode.SNAPSHOT_REPLAY, funnel=funnel
    )
    assert res_fp.ai_verdict == AIVerdict.LIKELY_FALSE_POSITIVE.value
    assert "Ubuntu" in res_fp.ai_reasoning

    # 2. CISA KEV HTTP/2 Rapid Reset on Akamai-shielded Production -> Mitigated by Edge/WAF
    kev_cve = CVERecord(
        cve_id="CVE-2023-44487",
        cvss_score=7.5,
        cvss_severity="HIGH",
        epss_score=0.941,
        epss_percentile=0.998,
        is_cisa_kev=True,
        raw_description="HTTP/2 Rapid Reset DoS attack.",
        matched_cpe=nginx_ubuntu.normalized_cpe or "",
        attack_vector="NETWORK",
        waf_mitigable=True,
    )
    prod_waf_ctx = AssetContextForJudge(
        hostname="aubank.in",
        environment="Production",
        is_shadow=False,
        is_exposed_non_prod=False,
        cdn_waf="Akamai",
        cloud_provider="Akamai Edge",
    )
    res_waf = await judge.evaluate(
        tech=nginx_ubuntu, cve=kev_cve, ctx=prod_waf_ctx, mode=ScanMode.SNAPSHOT_REPLAY, funnel=funnel
    )
    assert res_waf.ai_verdict == AIVerdict.MITIGATED_BY_EDGE_WAF.value
    assert any("Akamai" in c for c in res_waf.mitigating_controls)

    # 3. Same CISA KEV on unshielded UAT portal -> Likely Exploitable
    res_exp = await judge.evaluate(
        tech=nginx_ubuntu, cve=kev_cve, ctx=uat_ctx, mode=ScanMode.SNAPSHOT_REPLAY, funnel=funnel
    )
    assert res_exp.ai_verdict == AIVerdict.LIKELY_EXPLOITABLE.value
    assert funnel.raw_cves_matched == 3
    assert funnel.verified_actionable == 1

    # 4. Pluggable Gemini LLM provider parses strict JSON output cleanly
    gemini_json_reply = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "text": json.dumps(
                                {
                                    "ai_verdict": "Likely Exploitable",
                                    "ai_confidence": 0.93,
                                    "ai_reasoning": "Observed nginx 1.18.0 on exposed UAT portal lacks edge WAF protection against CISA KEV CVE-2023-44487.",
                                    "mitigating_controls": [],
                                    "remediation_steps": "Patch nginx and restrict UAT portal behind VPN or Akamai WAF.",
                                }
                            )
                        }
                    ]
                }
            }
        ]
    }

    def _gemini_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=json.dumps(gemini_json_reply))

    async with httpx.AsyncClient(transport=httpx.MockTransport(_gemini_handler)) as mock_llm:
        llm_judge = TwoStageCVEJudge(
            settings=Settings(ai_judge_provider="gemini", gemini_api_key="test-key"),
            http_client=mock_llm,
        )
        llm_res = await llm_judge.evaluate(
            tech=nginx_ubuntu, cve=kev_cve, ctx=uat_ctx, mode=ScanMode.LIVE_PASSIVE
        )
    assert llm_res.judge_provider == "gemini"
    assert llm_res.ai_verdict == AIVerdict.LIKELY_EXPLOITABLE.value
    assert llm_res.ai_confidence == pytest.approx(0.93)
