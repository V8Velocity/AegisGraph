"""
Deterministic Offline Snapshot Replay Loader (`mode="snapshot_replay"`).

Enables reliable, repeatable, zero-network hackathon demos and integration tests
while still enforcing the exact same `TargetAllowlist` guardrail on every host.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from app.core.guardrails import PassiveGuardrail
from app.fixtures.au_sandbox_demo import SANDBOX_DOMAIN, build_sandbox_hosts
from app.services.api_inventory.types import JSBundleArtifact, WebForensicsBundle
from app.services.discovery.dns_collector import infer_providers_from_dns
from app.services.discovery.types import (
    CTCertificateRecord,
    DNSRecordBundle,
    HTTPTLSMetadata,
    HostObservation,
)

_FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
_AUBANK_FIXTURE = _FIXTURES_DIR / "aubank_snapshot.json"


def _parse_host_entry(raw: Dict[str, Any]) -> HostObservation:
    ct_records = [
        CTCertificateRecord(
            cert_id=rec.get("cert_id"),
            common_name=rec.get("common_name"),
            issuer_name=rec.get("issuer_name"),
            not_before=rec.get("not_before"),
            not_after=rec.get("not_after"),
            serial_number=rec.get("serial_number"),
            sans=list(rec.get("sans") or []),
        )
        for rec in raw.get("ct_records", [])
    ]

    dns_raw = raw.get("dns") or {}
    dns_bundle = DNSRecordBundle(
        hostname=raw["hostname"],
        a_records=list(dns_raw.get("a_records") or []),
        aaaa_records=list(dns_raw.get("aaaa_records") or []),
        cname_records=list(dns_raw.get("cname_records") or []),
        ns_records=list(dns_raw.get("ns_records") or []),
        mx_records=list(dns_raw.get("mx_records") or []),
        txt_records=list(dns_raw.get("txt_records") or []),
        dmarc_record=dns_raw.get("dmarc_record"),
        dns_provider=dns_raw.get("dns_provider"),
        cloud_provider=dns_raw.get("cloud_provider"),
        cdn_waf=dns_raw.get("cdn_waf"),
        asn=dns_raw.get("asn"),
    )
    infer_providers_from_dns(dns_bundle)

    http_raw = raw.get("http_tls") or {}
    resp_headers = dict(http_raw.get("response_headers") or {})
    sec_headers = dict(http_raw.get("security_headers") or {})
    csp_header = (
        resp_headers.get("Content-Security-Policy")
        or resp_headers.get("content-security-policy")
        or sec_headers.get("content-security-policy")
    )
    forensics_raw = raw.get("web_forensics") or {}
    html_body = forensics_raw.get("html_body")

    http_meta = HTTPTLSMetadata(
        hostname=raw["hostname"],
        http_status=http_raw.get("http_status"),
        final_url=http_raw.get("final_url"),
        page_title=http_raw.get("page_title"),
        server_header=http_raw.get("server_header"),
        x_powered_by=http_raw.get("x_powered_by"),
        security_headers=sec_headers,
        response_headers=resp_headers,
        csp_header=csp_header,
        html_body=html_body,
        waf_cdn_detected=http_raw.get("waf_cdn_detected"),
        waf_evidence=list(http_raw.get("waf_evidence") or []),
        favicon_hash=http_raw.get("favicon_hash"),
        tls_metadata=dict(http_raw.get("tls_metadata") or {}),
    )

    js_bundles = [
        JSBundleArtifact(script_url=b["script_url"], content=b["content"])
        for b in (forensics_raw.get("js_bundles") or [])
        if b.get("script_url") and b.get("content")
    ]
    web_forensics = WebForensicsBundle(
        html_body=html_body,
        response_headers=resp_headers,
        csp_header=csp_header,
        robots_txt=forensics_raw.get("robots_txt"),
        sitemap_xml=forensics_raw.get("sitemap_xml"),
        openapi_specs=dict(forensics_raw.get("openapi_specs") or {}),
        graphql_introspection=forensics_raw.get("graphql_introspection"),
        js_bundles=js_bundles,
    )

    return HostObservation(
        hostname=raw["hostname"].lower().rstrip("."),
        discovery_sources=list(raw.get("discovery_sources") or ["snapshot_replay"]),
        ct_records=ct_records,
        dns=dns_bundle,
        http_tls=http_meta,
        web_forensics=web_forensics,
    )


def _generate_synthetic_domain_observations(
    seed_domain: str,
    org_name: str,
) -> List[HostObservation]:
    """Deterministic fallback fixture for custom authorized test domains."""
    brand_hash = "-104202601"
    hosts_payload = [
        {
            "hostname": seed_domain,
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [
                {
                    "cert_id": "9001",
                    "common_name": seed_domain,
                    "issuer_name": "CN=DigiCert Global G2 TLS RSA SHA256 2020 CA1",
                    "sans": [seed_domain, f"www.{seed_domain}"],
                }
            ],
            "dns": {
                "a_records": ["198.51.100.10"],
                "cname_records": [f"{seed_domain}.cdn.cloudflare.net"],
                "ns_records": ["ns1.cloudflare.com"],
                "txt_records": [f"v=spf1 include:{seed_domain} -all"],
                "dmarc_record": f"v=DMARC1; p=quarantine; rua=mailto:sec@{seed_domain}",
                "cdn_waf": "Cloudflare",
                "asn": "AS13335 (Cloudflare, Inc.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://{seed_domain}/",
                "page_title": f"{org_name} Official Website",
                "server_header": "cloudflare",
                "waf_cdn_detected": "Cloudflare",
                "waf_evidence": ["Server: cloudflare"],
                "favicon_hash": brand_hash,
                "tls_metadata": {
                    "subject_cn": seed_domain,
                    "subject_org": org_name,
                    "issuer_org": "DigiCert Inc",
                    "sans": [seed_domain, f"www.{seed_domain}"],
                    "days_to_expiry": 180,
                    "is_expired": False,
                    "tls_version": "TLSv1.3",
                },
            },
        },
        {
            "hostname": f"uat-portal.{seed_domain}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [
                {
                    "cert_id": "9002",
                    "common_name": f"uat-portal.{seed_domain}",
                    "issuer_name": "CN=R10, O=Let's Encrypt",
                    "sans": [f"uat-portal.{seed_domain}", seed_domain],
                }
            ],
            "dns": {
                "a_records": ["198.51.100.42"],
                "cname_records": ["ec2-198-51-100-42.ap-south-1.compute.amazonaws.com"],
                "cloud_provider": "AWS",
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://uat-portal.{seed_domain}/login",
                "page_title": f"{org_name} UAT Portal Login",
                "server_header": "nginx/1.22.1",
                "favicon_hash": brand_hash,
                "tls_metadata": {
                    "subject_cn": f"uat-portal.{seed_domain}",
                    "subject_org": None,
                    "issuer_org": "Let's Encrypt",
                    "sans": [f"uat-portal.{seed_domain}", seed_domain],
                    "days_to_expiry": 24,
                    "is_expired": False,
                    "tls_version": "TLSv1.2",
                },
            },
        },
    ]
    return [_parse_host_entry(item) for item in hosts_payload]


def _apply_drift_demo_mutations(observations: List[HostObservation]) -> List[HostObservation]:
    """
    Deterministic 'Day 2' scan delta for demonstrating Phase 4 Continuous Drift:
      - Adds newly exposed shadow QA portal `qa-upi.aubank.in` (NEW_SHADOW_ASSET + EXPOSED_NON_PROD + CERT_EXPIRING)
      - Simulates tech version drift on `uat-cards.aubank.in` (nginx 1.18.0 -> 1.20.1)
      - Weakens CSP on `netbanking.aubank.in` (adds `'unsafe-inline'` + newly injected 3rd-party analytics script)
      - Adds a newly exposed shadow API on `offers-promo.aubank.in`
    """
    for obs in observations:
        if obs.hostname == "uat-cards.aubank.in" and obs.http_tls:
            obs.http_tls.server_header = "nginx/1.20.1 (Ubuntu)"
            obs.http_tls.response_headers["Server"] = "nginx/1.20.1 (Ubuntu)"
            obs.http_tls.tls_metadata["days_to_expiry"] = 12
        elif obs.hostname == "netbanking.aubank.in" and obs.http_tls:
            weak_csp = (
                "default-src 'self'; script-src 'self' 'unsafe-inline' * https://wchat.freshchat.com "
                "https://cdn.segment.com; connect-src 'self' https://api.aubank.in https://partner-kyc.aubank.in"
            )
            obs.http_tls.csp_header = weak_csp
            obs.http_tls.response_headers["Content-Security-Policy"] = weak_csp
            obs.http_tls.security_headers["content-security-policy"] = weak_csp
            extra_script = '<script src="https://cdn.segment.com/analytics.js/v1/au/analytics.min.js"></script>'
            obs.http_tls.html_body = (obs.http_tls.html_body or "") + extra_script
            if obs.web_forensics:
                obs.web_forensics.csp_header = weak_csp
                obs.web_forensics.html_body = obs.http_tls.html_body
        elif obs.hostname == "offers-promo.aubank.in" and obs.web_forensics:
            obs.web_forensics.js_bundles.append(
                JSBundleArtifact(
                    script_url="https://offers-promo.aubank.in/static/upi-promo.min.js",
                    content="fetch('https://qa-upi.aubank.in/api/v2/upi/cashback-claim',{headers:{Authorization:'Bearer '+t}});",
                )
            )

    new_qa_host = _parse_host_entry(
        {
            "hostname": "qa-upi.aubank.in",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [
                {
                    "cert_id": "1048291999",
                    "common_name": "qa-upi.aubank.in",
                    "issuer_name": "C=US, O=Let's Encrypt, CN=R10",
                    "sans": ["qa-upi.aubank.in", "aubank.in"],
                }
            ],
            "dns": {
                "a_records": ["13.126.44.99"],
                "cname_records": ["ec2-13-126-44-99.ap-south-1.compute.amazonaws.com"],
                "cloud_provider": "AWS",
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": "https://qa-upi.aubank.in/",
                "page_title": "AU UPI QA Portal",
                "server_header": "nginx/1.18.0 (Ubuntu)",
                "response_headers": {
                    "Server": "nginx/1.18.0 (Ubuntu)",
                    "X-Robots-Tag": "noindex",
                    "X-Environment": "qa",
                },
                "favicon_hash": "-1492837461",
                "tls_metadata": {
                    "subject_cn": "qa-upi.aubank.in",
                    "issuer_org": "Let's Encrypt",
                    "sans": ["qa-upi.aubank.in", "aubank.in"],
                    "days_to_expiry": 9,
                    "is_expired": False,
                    "tls_version": "TLSv1.2",
                    "chain_verified": True,
                },
            },
            "web_forensics": {
                "html_body": "<html><head><title>AU UPI QA Portal</title></head><body><div>QA Environment</div></body></html>",
                "robots_txt": "User-agent: *\nDisallow: /\nDisallow: /api/v1/internal/upi-sim\n",
            },
        }
    )
    observations.append(new_qa_host)
    return observations


def load_snapshot_observations(
    target_domains: Sequence[str],
    guardrail: PassiveGuardrail,
    org_name: str,
    *,
    snapshot_variant: Optional[str] = None,
) -> List[HostObservation]:
    """
    Load deterministic offline observations for the requested target domains.
    Every single host is strictly validated through `guardrail.validate_target`.
    Set `snapshot_variant="drift_demo"` on a follow-up scan to demonstrate Day-2 drift events.
    """
    observations: List[HostObservation] = []
    seen_hosts = set()

    aubank_data: Dict[str, Any] = {}
    if _AUBANK_FIXTURE.exists():
        aubank_data = json.loads(_AUBANK_FIXTURE.read_text(encoding="utf-8"))

    for raw_domain in target_domains:
        domain = guardrail.validate_target(raw_domain)

        if domain == SANDBOX_DOMAIN or domain.endswith(f".{SANDBOX_DOMAIN}"):
            variant = (
                "day2_drift"
                if snapshot_variant in {"day2_drift", "drift_demo"}
                else "day1_baseline"
            )
            raw_hosts = build_sandbox_hosts(variant=variant)
            matched_entries = [
                _parse_host_entry(item)
                for item in raw_hosts
                if item["hostname"] == domain or item["hostname"].endswith(f".{domain}")
            ]
        elif domain == "aubank.in" or domain.endswith(".aubank.in"):
            raw_hosts = aubank_data.get("hosts", [])
            matched_entries = [
                _parse_host_entry(item)
                for item in raw_hosts
                if item["hostname"] == domain or item["hostname"].endswith(f".{domain}")
            ]
            if snapshot_variant in {"day2_drift", "drift_demo"} and domain == "aubank.in":
                matched_entries = _apply_drift_demo_mutations(matched_entries)
        else:
            matched_entries = _generate_synthetic_domain_observations(domain, org_name)

        for obs in matched_entries:
            # Hard-enforce TargetAllowlist even on offline replay entries
            ok, normalized = guardrail.allowlist.is_allowed(obs.hostname)
            if ok and normalized not in seen_hosts:
                obs.hostname = normalized
                seen_hosts.add(normalized)
                observations.append(obs)

    return observations
