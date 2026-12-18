"""
Authorized Banking Sandbox Demo Dataset (`demo-bank.sandbox.local`) — Phase 6.

Strictly fictionalized, offline deterministic passive OSINT telemetry designed
for a rock-solid 7-minute hackathon jury pitch without ever touching unauthorized
live production infrastructure.

Provides two chronological snapshots:
  - Day 1 Baseline (`day1_baseline`): 18 external assets (13 Known Prod, 3 Shadow,
    2 Exposed Non-Prod), 12+ APIs (incl. 4+ undocumented Shadow APIs with JS line
    snippets), realistic CVE triage funnel (140 -> 82 -> 24 -> 6 verified actionable),
    and 8+ 3rd-party & 4th-party supply-chain vendors.
  - Day 2 Drift (`day2_drift`): Adds newly exposed `uat-cards.demo-bank.sandbox.local`
    (no WAF, X-Robots-Tag: noindex, TLS cert expiring in 11 days), injects a new
    unpinned 3rd-party analytics script + weakened CSP on `netbanking`, surfaces a
    new Shadow GraphQL endpoint, and shifts `nginx` version on `dev-onboarding`.
"""

from __future__ import annotations

from typing import Any, Dict, List

SANDBOX_DOMAIN = "demo-bank.sandbox.local"
BRAND_FAVICON_MMH3 = "-1847291042"

SANDBOX_ORGANIZATION_SPEC: Dict[str, Any] = {
    "name": "AU Digital Banking Sandbox (Demo)",
    "primary_domains": [SANDBOX_DOMAIN],
    "allowed_scope": [SANDBOX_DOMAIN, f"*.{SANDBOX_DOMAIN}"],
    "known_inventory": [
        SANDBOX_DOMAIN,
        f"netbanking.{SANDBOX_DOMAIN}",
        f"loans-apply.{SANDBOX_DOMAIN}",
        f"cards-api.{SANDBOX_DOMAIN}",
        f"openbanking.{SANDBOX_DOMAIN}",
        f"corporate.{SANDBOX_DOMAIN}",
        f"payments.{SANDBOX_DOMAIN}",
        f"cdn.{SANDBOX_DOMAIN}",
        f"assets-static.{SANDBOX_DOMAIN}",
        f"auth.{SANDBOX_DOMAIN}",
        f"mail.{SANDBOX_DOMAIN}",
        f"status.{SANDBOX_DOMAIN}",
        f"partner-hub.{SANDBOX_DOMAIN}",
    ],
    "expected_tls_orgs": ["AU Digital Banking Sandbox Limited"],
    "brand_favicon_hashes": [BRAND_FAVICON_MMH3],
}


def _prod_tls(
    cn: str,
    sans: List[str],
    *,
    days_to_expiry: int = 165,
    issuer_org: str = "DigiCert Inc",
    tls_version: str = "TLSv1.3",
    subject_org: str | None = "AU Digital Banking Sandbox Limited",
    chain_verified: bool = True,
) -> Dict[str, Any]:
    return {
        "subject_cn": cn,
        "subject_org": subject_org,
        "subject_ou": "Digital Security Engineering",
        "issuer_cn": f"{issuer_org} TLS RSA SHA256 CA",
        "issuer_org": issuer_org,
        "sans": sans,
        "not_before": "2026-04-01T00:00:00+00:00",
        "not_after": "2027-05-30T23:59:59+00:00",
        "days_to_expiry": days_to_expiry,
        "is_expired": days_to_expiry < 0,
        "tls_version": tls_version,
        "cipher_suite": "TLS_AES_256_GCM_SHA384" if tls_version == "TLSv1.3" else "ECDHE-RSA-AES256-GCM-SHA384",
        "chain_verified": chain_verified,
    }


def _dv_short_tls(
    cn: str,
    sans: List[str],
    *,
    days_to_expiry: int = 24,
    issuer_org: str = "Let's Encrypt",
    subject_org: str | None = None,
    chain_verified: bool = True,
) -> Dict[str, Any]:
    return {
        "subject_cn": cn,
        "subject_org": subject_org,
        "subject_ou": None,
        "issuer_cn": "R10" if chain_verified else cn,
        "issuer_org": issuer_org if chain_verified else cn,
        "sans": sans,
        "not_before": "2026-10-05T00:00:00+00:00",
        "not_after": "2027-01-03T23:59:59+00:00",
        "days_to_expiry": days_to_expiry,
        "is_expired": days_to_expiry < 0,
        "tls_version": "TLSv1.2",
        "cipher_suite": "ECDHE-RSA-AES128-GCM-SHA256",
        "chain_verified": chain_verified,
    }


def build_sandbox_hosts(variant: str = "day1_baseline") -> List[Dict[str, Any]]:
    """
    Build the complete 18-asset Day 1 Baseline (or 19-asset Day 2 Drift)
    authorized banking sandbox fixture.
    """
    d = SANDBOX_DOMAIN
    is_day2 = variant in {"day2_drift", "drift_demo"}

    netbanking_csp = (
        f"default-src 'self'; script-src 'self' 'unsafe-inline' * https://wchat.freshchat.com "
        f"https://www.googletagmanager.com https://cdn.segment.com; "
        f"connect-src 'self' https://cards-api.{d} https://openbanking.{d}"
        if is_day2
        else f"default-src 'self'; script-src 'self' https://wchat.freshchat.com https://www.googletagmanager.com; "
        f"connect-src 'self' https://cards-api.{d} https://openbanking.{d}"
    )

    netbanking_html = (
        f"<html><head><title>AU Sandbox 0101 NetBanking Login</title>"
        f'<script src="/assets/netbanking-core.min.js"></script>'
        f'<script src="https://wchat.freshchat.com/js/widget.js"></script>'
        f'<script src="https://www.googletagmanager.com/gtag/js?id=G-SAND01"></script>'
        + (
            '<script src="https://cdn.segment.com/analytics.js/v1/demo-bank/analytics.min.js"></script>'
            if is_day2
            else ""
        )
        + "</head><body><div>Sign in to AU Sandbox NetBanking</div></body></html>"
    )

    loans_js_bundles: List[Dict[str, str]] = [
        {
            "script_url": f"https://loans-apply.{d}/static/loans-bundle.min.js",
            "content": (
                f"var cfg={{env:'prod'}};function preApprove(d){{return fetch('/api/v2/loans/instant-preapprove',"
                f"{{method:'POST',headers:{{'X-API-Key':'sandbox-loans-key'}},body:JSON.stringify(d)}})}}"
                f"function syncKyc(t){{return fetch('https://dev-onboarding.{d}/api/v1/kyc/bypass-check',"
                f"{{headers:{{Authorization:'Bearer '+t}}}})}};"
            ),
        }
    ]
    if is_day2:
        loans_js_bundles.append(
            {
                "script_url": f"https://loans-apply.{d}/static/cards-graphql-widget.min.js",
                "content": (
                    f"const fetchCardOffers=()=>fetch('https://cards-api.{d}/graphql',"
                    f"{{method:'POST',headers:{{Authorization:'Bearer '+tok}},body:JSON.stringify("
                    f"{{operationName:'GetCustomerCards',query:'query GetCustomerCards{{cards{{maskedPan,limit}}}}'}})}});"
                ),
            }
        )

    hosts: List[Dict[str, Any]] = [
        # 1. Primary Apex Domain (Known Production)
        {
            "hostname": d,
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2001", "common_name": d, "sans": [d, f"www.{d}", f"netbanking.{d}"]}],
            "dns": {
                "a_records": ["23.45.210.10"],
                "cname_records": [f"{d}.edgekey.net"],
                "ns_records": ["a1-12.akam.net", "a13-65.akam.net"],
                "mx_records": [f"demo-bank.mail.protection.outlook.com"],
                "txt_records": [
                    "v=spf1 include:spf.protection.outlook.com include:sendgrid.net ip4:203.112.155.0/24 -all",
                    "google-site-verification=sandbox-demo-token-2026",
                ],
                "dmarc_record": f"v=DMARC1; p=reject; rua=mailto:dmarc@{d}",
                "dns_provider": "Akamai Edge DNS",
                "cloud_provider": "Akamai Edge",
                "cdn_waf": "Akamai",
                "asn": "AS20940 (Akamai International B.V.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://{d}/",
                "page_title": "AU Digital Banking Sandbox | Retail & Corporate Banking",
                "server_header": "AkamaiGHost",
                "response_headers": {
                    "Server": "AkamaiGHost",
                    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
                    "Content-Security-Policy": (
                        f"default-src 'self'; script-src 'self' 'unsafe-inline' https://wchat.freshchat.com "
                        f"https://www.googletagmanager.com; connect-src 'self' https://cards-api.{d} "
                        f"https://uat-cards.{d}/api/v1/cards/preview; frame-src 'self' https://checkout.razorpay.com"
                    ),
                },
                "security_headers": {
                    "strict-transport-security": "max-age=31536000; includeSubDomains; preload",
                    "content-security-policy": (
                        f"default-src 'self'; script-src 'self' 'unsafe-inline' https://wchat.freshchat.com "
                        f"https://www.googletagmanager.com; connect-src 'self' https://cards-api.{d} "
                        f"https://uat-cards.{d}/api/v1/cards/preview; frame-src 'self' https://checkout.razorpay.com"
                    ),
                    "x-frame-options": "SAMEORIGIN",
                },
                "waf_cdn_detected": "Akamai",
                "waf_evidence": ["Server: AkamaiGHost"],
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(d, [d, f"www.{d}", f"netbanking.{d}"], days_to_expiry=190),
            },
            "web_forensics": {
                "html_body": (
                    f"<html><head><title>AU Digital Banking Sandbox</title>"
                    f'<script src="/static/jquery-3.5.1.min.js"></script>'
                    f'<script src="/static/main.a91f.min.js"></script>'
                    f'<script src="https://wchat.freshchat.com/js/widget.js"></script>'
                    f'<script src="https://www.googletagmanager.com/gtag/js?id=G-SAND01"></script>'
                    f"</head><body><h1>AU Digital Banking Sandbox</h1></body></html>"
                ),
                "js_bundles": [
                    {
                        "script_url": f"https://{d}/static/main.a91f.min.js",
                        "content": (
                            f"function loadLeadWidget(){{return fetch('/api/v2/leads/quick-callback',"
                            f"{{method:'POST',headers:{{'X-API-Key':'pub-lead-2026'}}}})}}"
                            f"function previewCard(t){{return fetch('https://uat-cards.{d}/api/v1/cards/limit-override',"
                            f"{{headers:{{Authorization:'Bearer '+t}}}})}};"
                        ),
                    }
                ],
            },
        },
        # 2. NetBanking Portal (Known Production)
        {
            "hostname": f"netbanking.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2002", "common_name": f"netbanking.{d}", "sans": [f"netbanking.{d}", d]}],
            "dns": {
                "a_records": ["203.112.155.20"],
                "cname_records": [f"netbanking.{d}.akamaiedge.net"],
                "cloud_provider": "On-Prem / Bank DC",
                "cdn_waf": "Akamai",
                "asn": "AS134821 (AU Sandbox Bank DC)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://netbanking.{d}/login",
                "page_title": "AU Sandbox 0101 NetBanking Login",
                "server_header": "AkamaiGHost",
                "response_headers": {
                    "Server": "AkamaiGHost",
                    "Content-Security-Policy": netbanking_csp,
                    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
                },
                "security_headers": {
                    "content-security-policy": netbanking_csp,
                    "strict-transport-security": "max-age=63072000; includeSubDomains",
                    "x-frame-options": "DENY",
                },
                "waf_cdn_detected": "Akamai",
                "waf_evidence": ["Server: AkamaiGHost"],
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(f"netbanking.{d}", [f"netbanking.{d}", d], days_to_expiry=210),
            },
            "web_forensics": {
                "html_body": netbanking_html,
                "js_bundles": [
                    {
                        "script_url": f"https://netbanking.{d}/assets/netbanking-core.min.js",
                        "content": (
                            f"function keepAlive(){{return fetch('/api/v1/session/keepalive',{{credentials:'include'}})}}"
                            f"\nconst impsSoap='https://netbanking.{d}/services/ImpsSettlement.asmx';\n"
                        ),
                    }
                ],
            },
        },
        # 3. Loans Apply Portal (Known Production)
        {
            "hostname": f"loans-apply.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2003", "common_name": f"loans-apply.{d}", "sans": [f"loans-apply.{d}", d]}],
            "dns": {
                "a_records": ["23.45.210.42"],
                "cname_records": [f"loans-apply.{d}.edgekey.net"],
                "cloud_provider": "AWS",
                "cdn_waf": "Akamai",
                "asn": "AS20940 (Akamai International B.V.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://loans-apply.{d}/",
                "page_title": "AU Sandbox Instant Personal & Home Loans",
                "server_header": "AkamaiGHost",
                "response_headers": {
                    "Server": "AkamaiGHost",
                    "Content-Security-Policy": f"default-src 'self'; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com https://www.googletagmanager.com; connect-src 'self' https://openbanking.{d}",
                },
                "security_headers": {
                    "content-security-policy": f"default-src 'self'; script-src 'self' 'unsafe-inline' https://checkout.razorpay.com https://www.googletagmanager.com; connect-src 'self' https://openbanking.{d}",
                },
                "waf_cdn_detected": "Akamai",
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(f"loans-apply.{d}", [f"loans-apply.{d}", d], days_to_expiry=145),
            },
            "web_forensics": {
                "html_body": (
                    f"<html><head><title>AU Sandbox Instant Loans</title>"
                    f'<script src="/static/loans-bundle.min.js"></script>'
                    f'<script src="https://checkout.razorpay.com/v1/checkout.js"></script>'
                    f'<script src="https://www.googletagmanager.com/gtag/js?id=G-SAND01"></script>'
                    f"</head><body><h1>Instant Loans</h1></body></html>"
                ),
                "js_bundles": loans_js_bundles,
            },
        },
        # 4. Cards API Gateway (Known Production — OpenAPI documented)
        {
            "hostname": f"cards-api.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2004", "common_name": f"cards-api.{d}", "sans": [f"cards-api.{d}", d]}],
            "dns": {
                "a_records": ["13.234.88.101"],
                "cname_records": ["d2sandcards.cloudfront.net"],
                "cloud_provider": "AWS",
                "cdn_waf": "AWS CloudFront",
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 401,
                "final_url": f"https://cards-api.{d}/",
                "server_header": "CloudFront",
                "response_headers": {"Server": "CloudFront", "X-Amz-Cf-Id": "SANDCARDS=="},
                "security_headers": {"strict-transport-security": "max-age=31536000"},
                "waf_cdn_detected": "AWS CloudFront",
                "tls_metadata": _prod_tls(f"cards-api.{d}", [f"cards-api.{d}", d], issuer_org="Amazon"),
            },
            "web_forensics": {
                "openapi_specs": {
                    "/openapi.json": {
                        "openapi": "3.0.3",
                        "info": {"title": "AU Sandbox Cards API", "version": "1.2.0"},
                        "servers": [{"url": f"https://cards-api.{d}"}],
                        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
                        "paths": {
                            "/v1/cards/catalog": {"get": {"security": []}},
                            "/v1/cards/statements": {"get": {}},
                            "/v1/cards/freeze": {"post": {}},
                            "/v1/cards/rewards": {"get": {}},
                        },
                    }
                },
            },
        },
        # 5. Open Banking API Gateway (Known Production — OpenAPI documented)
        {
            "hostname": f"openbanking.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2005", "common_name": f"openbanking.{d}", "sans": [f"openbanking.{d}", d]}],
            "dns": {
                "a_records": ["13.234.88.102"],
                "cname_records": ["d2sandopen.cloudfront.net"],
                "cloud_provider": "AWS",
                "cdn_waf": "AWS CloudFront",
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 401,
                "final_url": f"https://openbanking.{d}/",
                "server_header": "CloudFront",
                "response_headers": {"Server": "CloudFront", "X-Amz-Cf-Id": "SANDOPEN=="},
                "security_headers": {"strict-transport-security": "max-age=31536000"},
                "waf_cdn_detected": "AWS CloudFront",
                "tls_metadata": _prod_tls(f"openbanking.{d}", [f"openbanking.{d}", d], issuer_org="Amazon"),
            },
            "web_forensics": {
                "openapi_specs": {
                    "/openapi.json": {
                        "openapi": "3.0.3",
                        "info": {"title": "AU Sandbox Open Banking API", "version": "2.0.0"},
                        "servers": [{"url": f"https://openbanking.{d}"}],
                        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
                        "paths": {
                            "/v2/branches": {"get": {"security": []}},
                            "/v2/accounts/balance": {"get": {}},
                            "/v2/upi/vpa-verify": {"post": {}},
                        },
                    }
                },
            },
        },
        # 6. Corporate Banking Portal (Known Production)
        {
            "hostname": f"corporate.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2006", "common_name": f"corporate.{d}", "sans": [f"corporate.{d}", d]}],
            "dns": {
                "a_records": ["203.112.155.25"],
                "cname_records": [f"corporate.{d}.akamaiedge.net"],
                "cloud_provider": "On-Prem / Bank DC",
                "cdn_waf": "Akamai",
                "asn": "AS134821 (AU Sandbox Bank DC)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://corporate.{d}/",
                "page_title": "AU Sandbox Corporate Treasury Portal",
                "server_header": "AkamaiGHost",
                "response_headers": {
                    "Server": "AkamaiGHost",
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'; script-src 'self' https://wchat.freshchat.com",
                },
                "security_headers": {"strict-transport-security": "max-age=31536000"},
                "waf_cdn_detected": "Akamai",
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(f"corporate.{d}", [f"corporate.{d}", d], days_to_expiry=180),
            },
            "web_forensics": {
                "html_body": (
                    f"<html><head><title>Corporate Treasury</title>"
                    f'<script src="https://wchat.freshchat.com/js/widget.js"></script>'
                    f"</head><body><h1>Corporate Banking</h1></body></html>"
                ),
            },
        },
        # 7. Payments Checkout Portal (Known Production)
        {
            "hostname": f"payments.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2007", "common_name": f"payments.{d}", "sans": [f"payments.{d}", d]}],
            "dns": {
                "a_records": ["203.112.155.30"],
                "cname_records": [f"payments.{d}.edgekey.net"],
                "cloud_provider": "On-Prem / Bank DC",
                "cdn_waf": "Akamai",
                "asn": "AS134821 (AU Sandbox Bank DC)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://payments.{d}/",
                "page_title": "AU Sandbox BillPay & UPI Checkout",
                "server_header": "AkamaiGHost",
                "response_headers": {
                    "Server": "AkamaiGHost",
                    "Strict-Transport-Security": "max-age=31536000",
                    "Content-Security-Policy": "default-src 'self'; script-src 'self' https://checkout.razorpay.com",
                },
                "security_headers": {"strict-transport-security": "max-age=31536000"},
                "waf_cdn_detected": "Akamai",
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(f"payments.{d}", [f"payments.{d}", d], days_to_expiry=195),
            },
            "web_forensics": {
                "html_body": (
                    f"<html><head><title>BillPay Checkout</title>"
                    f'<script src="https://checkout.razorpay.com/v1/checkout.js"></script>'
                    f"</head><body><h1>BillPay</h1></body></html>"
                ),
            },
        },
        # 8. CDN Static Host (Known Production)
        {
            "hostname": f"cdn.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2008", "common_name": f"cdn.{d}", "sans": [f"cdn.{d}", d]}],
            "dns": {
                "a_records": ["23.45.210.88"],
                "cname_records": [f"cdn.{d}.edgekey.net"],
                "cloud_provider": "Akamai Edge",
                "cdn_waf": "Akamai",
                "asn": "AS20940 (Akamai International B.V.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://cdn.{d}/",
                "server_header": "AkamaiGHost",
                "response_headers": {"Server": "AkamaiGHost"},
                "security_headers": {"strict-transport-security": "max-age=31536000"},
                "waf_cdn_detected": "Akamai",
                "tls_metadata": _prod_tls(f"cdn.{d}", [f"cdn.{d}", d], days_to_expiry=170),
            },
        },
        # 9. Static Assets S3 Bucket (Known Production)
        {
            "hostname": f"assets-static.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2009", "common_name": f"assets-static.{d}", "sans": [f"assets-static.{d}", d]}],
            "dns": {
                "a_records": ["54.230.44.19"],
                "cname_records": ["d2assetsstatic.cloudfront.net"],
                "cloud_provider": "AWS",
                "cdn_waf": "AWS CloudFront",
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 403,
                "final_url": f"https://assets-static.{d}/",
                "server_header": "AmazonS3",
                "response_headers": {"Server": "AmazonS3"},
                "waf_cdn_detected": "AWS CloudFront",
                "tls_metadata": _prod_tls(f"assets-static.{d}", [f"assets-static.{d}", d], issuer_org="Amazon"),
            },
        },
        # 10. SSO Auth Identity Provider (Known Production)
        {
            "hostname": f"auth.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2010", "common_name": f"auth.{d}", "sans": [f"auth.{d}", d]}],
            "dns": {
                "a_records": ["23.45.210.99"],
                "cname_records": ["demo-bank.okta.com"],
                "cloud_provider": "Okta Cloud",
                "cdn_waf": "Akamai",
                "asn": "AS20940 (Akamai International B.V.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://auth.{d}/oauth2/v1/authorize",
                "page_title": "AU Sandbox Single Sign-On",
                "server_header": "AkamaiGHost",
                "response_headers": {"Server": "AkamaiGHost", "Strict-Transport-Security": "max-age=63072000"},
                "security_headers": {"strict-transport-security": "max-age=63072000", "x-frame-options": "DENY"},
                "waf_cdn_detected": "Akamai",
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(f"auth.{d}", [f"auth.{d}", d], days_to_expiry=205),
            },
        },
        # 11. Mail Gateway (Known Production)
        {
            "hostname": f"mail.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2011", "common_name": f"mail.{d}", "sans": [f"mail.{d}", d]}],
            "dns": {
                "a_records": ["203.112.155.12"],
                "mx_records": ["demo-bank.mail.protection.outlook.com"],
                "txt_records": ["v=spf1 include:spf.protection.outlook.com include:sendgrid.net -all"],
                "cloud_provider": "Microsoft Azure",
                "cdn_waf": "Akamai",
                "asn": "AS134821 (AU Sandbox Bank DC)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://mail.{d}/",
                "page_title": "AU Sandbox Webmail",
                "server_header": "AkamaiGHost",
                "response_headers": {"Server": "AkamaiGHost"},
                "waf_cdn_detected": "Akamai",
                "tls_metadata": _prod_tls(f"mail.{d}", [f"mail.{d}", d], days_to_expiry=160),
            },
        },
        # 12. Status Page (Known Production)
        {
            "hostname": f"status.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2012", "common_name": f"status.{d}", "sans": [f"status.{d}", d]}],
            "dns": {
                "a_records": ["104.21.52.14"],
                "cname_records": [f"status.{d}.cdn.cloudflare.net"],
                "cloud_provider": "Cloudflare",
                "cdn_waf": "Cloudflare",
                "asn": "AS13335 (Cloudflare, Inc.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://status.{d}/",
                "page_title": "AU Sandbox System Status",
                "server_header": "cloudflare",
                "response_headers": {"Server": "cloudflare", "CF-Ray": "8f91abc-BOM"},
                "security_headers": {"strict-transport-security": "max-age=31536000"},
                "waf_cdn_detected": "Cloudflare",
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(f"status.{d}", [f"status.{d}", d], issuer_org="Google Trust Services"),
            },
        },
        # 13. Partner Hub (Known Production — Legacy Apache + EOL PHP 7.4.33, NO WAF!)
        {
            "hostname": f"partner-hub.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2013", "common_name": f"partner-hub.{d}", "sans": [f"partner-hub.{d}", d]}],
            "dns": {
                "a_records": ["203.112.155.87"],
                "cloud_provider": "On-Prem / Bank DC",
                "cdn_waf": None,
                "asn": "AS134821 (AU Sandbox Bank DC)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://partner-hub.{d}/",
                "page_title": "AU Sandbox DSA & Partner Onboarding Portal",
                "server_header": "Apache/2.4.52 (Ubuntu)",
                "x_powered_by": "PHP/7.4.33",
                "response_headers": {
                    "Server": "Apache/2.4.52 (Ubuntu)",
                    "X-Powered-By": "PHP/7.4.33",
                    "Set-Cookie": "PHPSESSID=sandpartner99; Path=/; HttpOnly",
                },
                "security_headers": {"x-frame-options": "SAMEORIGIN"},
                "waf_cdn_detected": None,
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _prod_tls(
                    f"partner-hub.{d}",
                    [f"partner-hub.{d}", d],
                    days_to_expiry=34,
                    tls_version="TLSv1.2",
                ),
            },
            "web_forensics": {
                "robots_txt": "User-agent: *\nDisallow: /partner/v1/dsa-commission\n",
                "js_bundles": [
                    {
                        "script_url": f"https://partner-hub.{d}/js/partner-portal.min.js",
                        "content": (
                            f"const kycWsdl='https://partner-hub.{d}/soap/PartnerKyc.wsdl';"
                            f"fetch('/partner/v1/dsa-commission',{{headers:{{Authorization:'Basic cGFydG5lcjpkZW1v'}}}});"
                        ),
                    }
                ],
            },
        },
        # 14. SHADOW ASSET #1 — Forgotten Marketing Microsite (attributed via Favicon mmh3 + SAN)
        {
            "hostname": f"festive-offers.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [{"cert_id": "2014", "common_name": f"festive-offers.{d}", "sans": [f"festive-offers.{d}", d]}],
            "dns": {
                "a_records": ["104.21.52.88"],
                "cname_records": [f"festive-offers.{d}.cdn.cloudflare.net"],
                "txt_records": [f"v=spf1 include:{d} ~all"],
                "cloud_provider": "Cloudflare Pages",
                "cdn_waf": "Cloudflare",
                "asn": "AS13335 (Cloudflare, Inc.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://festive-offers.{d}/",
                "page_title": "AU Sandbox Festive Cashback Offers Portal",
                "server_header": "cloudflare",
                "response_headers": {"Server": "cloudflare", "CF-Ray": "8f91offer-BOM"},
                "waf_cdn_detected": "Cloudflare",
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _dv_short_tls(f"festive-offers.{d}", [f"festive-offers.{d}", d], days_to_expiry=44),
            },
            "web_forensics": {
                "html_body": (
                    f"<html><head><title>Festive Cashback Offers</title>"
                    f'<script src="/static/jquery-3.5.1.min.js"></script>'
                    f'<script src="https://www.googletagmanager.com/gtag/js?id=G-SAND01"></script>'
                    f"</head><body><h1>Festive Offers</h1></body></html>"
                ),
                "js_bundles": [
                    {
                        "script_url": f"https://festive-offers.{d}/static/offers.min.js",
                        "content": "function redeem(c){return fetch('/api/v1/offers/redeem',{method:'POST',headers:{'X-API-Key':'promo-open'}});}",
                    }
                ],
            },
        },
        # 15. SHADOW ASSET #2 — Abandoned Campaign Portal (No WAF, expiring cert on Day 2!)
        {
            "hostname": f"legacy-diwali-campaign.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [
                {
                    "cert_id": "2015",
                    "common_name": f"legacy-diwali-campaign.{d}",
                    "sans": [f"legacy-diwali-campaign.{d}", d],
                }
            ],
            "dns": {
                "a_records": ["13.126.88.55"],
                "cname_records": ["ec2-13-126-88-55.ap-south-1.compute.amazonaws.com"],
                "cloud_provider": "AWS",
                "cdn_waf": None,
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://legacy-diwali-campaign.{d}/",
                "page_title": "AU Sandbox Diwali Rewards Campaign",
                "server_header": "nginx/1.18.0 (Ubuntu)",
                "response_headers": {"Server": "nginx/1.18.0 (Ubuntu)"},
                "waf_cdn_detected": None,
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _dv_short_tls(
                    f"legacy-diwali-campaign.{d}",
                    [f"legacy-diwali-campaign.{d}", d],
                    days_to_expiry=19 if is_day2 else 36,
                ),
            },
            "web_forensics": {
                "html_body": (
                    f"<html><head><title>Diwali Rewards Campaign</title>"
                    f'<script src="/static/jquery-3.5.1.min.js"></script>'
                    f"</head><body><h1>Campaign Archive</h1></body></html>"
                ),
            },
        },
        # 16. SHADOW ASSET #3 — Uninventoried Cloud Storage Bucket
        {
            "hostname": f"statements-archive-bucket.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [
                {
                    "cert_id": "2016",
                    "common_name": f"statements-archive-bucket.{d}",
                    "sans": [f"statements-archive-bucket.{d}", d],
                }
            ],
            "dns": {
                "a_records": ["52.219.156.91"],
                "cname_records": ["demo-bank-statements-archive.s3.ap-south-1.amazonaws.com"],
                "cloud_provider": "AWS",
                "cdn_waf": None,
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 403,
                "final_url": f"https://statements-archive-bucket.{d}/",
                "server_header": "AmazonS3",
                "response_headers": {"Server": "AmazonS3"},
                "waf_cdn_detected": None,
                "tls_metadata": _prod_tls(
                    "*.s3.ap-south-1.amazonaws.com",
                    ["*.s3.ap-south-1.amazonaws.com", f"statements-archive-bucket.{d}"],
                    subject_org=None,
                    issuer_org="Amazon",
                ),
            },
        },
        # 17. EXPOSED NON-PROD #1 — Dev Onboarding Portal (86%: Subdomain+TXT + Bank /24 IP + SAN + Favicon)
        {
            "hostname": f"dev-onboarding.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [
                {
                    "cert_id": "2017",
                    "common_name": f"dev-onboarding.{d}",
                    "sans": [f"dev-onboarding.{d}", f"dev-kyc.{d}"],
                }
            ],
            "dns": {
                "a_records": ["203.112.155.12"],
                "cname_records": ["ec2-13-126-88-70.ap-south-1.compute.amazonaws.com"],
                "txt_records": [f"v=spf1 include:{d} ~all"],
                "cloud_provider": "AWS",
                "cdn_waf": None,
                "asn": "AS134821 (AU Sandbox Bank DC)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://dev-onboarding.{d}/login",
                "page_title": "AU Sandbox Dev Onboarding Portal - Development Build",
                "server_header": "nginx/1.20.1 (Ubuntu)" if is_day2 else "nginx/1.18.0 (Ubuntu)",
                "x_powered_by": "Express",
                "response_headers": {
                    "Server": "nginx/1.20.1 (Ubuntu)" if is_day2 else "nginx/1.18.0 (Ubuntu)",
                    "X-Powered-By": "Express",
                    "X-Robots-Tag": "noindex, nofollow",
                    "X-Environment": "dev",
                    "X-Debug-Token": "dbg-991a",
                },
                "waf_cdn_detected": None,
                "favicon_hash": BRAND_FAVICON_MMH3,
                "tls_metadata": _dv_short_tls(
                    f"dev-onboarding.{d}",
                    [f"dev-onboarding.{d}", f"dev-kyc.{d}"],
                    days_to_expiry=40,
                    chain_verified=False,
                ),
            },
            "web_forensics": {
                "html_body": (
                    "<html><head><title>Dev Onboarding Portal</title></head>"
                    "<body><div class='banner'>Development Build — Internal Testing Only</div></body></html>"
                ),
                "robots_txt": "User-agent: *\nDisallow: /\nDisallow: /api/v1/internal/kyc-mock\n",
            },
        },
        # 18. EXPOSED NON-PROD #2 (Baseline) — QA Rewards Portal
        {
            "hostname": f"qa-rewards.{d}",
            "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
            "ct_records": [
                {
                    "cert_id": "2018",
                    "common_name": f"qa-rewards.{d}",
                    "sans": [f"qa-rewards.{d}", d],
                }
            ],
            "dns": {
                "a_records": ["203.112.155.74"],
                "cname_records": ["ec2-13-126-88-74.ap-south-1.compute.amazonaws.com"],
                "txt_records": [f"v=spf1 include:{d} ~all"],
                "cloud_provider": "AWS",
                "cdn_waf": None,
                "asn": "AS16509 (Amazon.com, Inc.)",
            },
            "http_tls": {
                "http_status": 200,
                "final_url": f"https://qa-rewards.{d}/",
                "page_title": "AU Sandbox QA Rewards Portal",
                "server_header": "Apache/2.4.52 (Ubuntu)",
                "response_headers": {
                    "Server": "Apache/2.4.52 (Ubuntu)",
                    "X-Robots-Tag": "noindex",
                    "X-Environment": "qa",
                },
                "waf_cdn_detected": None,
                "favicon_hash": None,
                "tls_metadata": _dv_short_tls(f"qa-rewards.{d}", [f"qa-rewards.{d}", d], days_to_expiry=48),
            },
            "web_forensics": {
                "html_body": (
                    "<html><head><title>QA Rewards Portal</title></head>"
                    "<body><div>QA Environment — Do Not Use Real Credentials</div></body></html>"
                ),
                "robots_txt": "User-agent: *\nDisallow: /\n",
            },
        },
    ]

    # DAY 2 DRIFT ADDITION: Newly exposed UAT Credit Cards Portal (`uat-cards.demo-bank.sandbox.local`)
    # Triggers NEW_SHADOW_ASSET + EXPOSED_NON_PROD + CERT_EXPIRING (11 days) + NEW_API!
    if is_day2:
        hosts.append(
            {
                "hostname": f"uat-cards.{d}",
                "discovery_sources": ["snapshot_replay", "ct_logs", "passive_dns", "http_tls"],
                "ct_records": [
                    {
                        "cert_id": "2019",
                        "common_name": f"uat-cards.{d}",
                        "sans": [f"uat-cards.{d}", f"cards-staging.{d}", d],
                    }
                ],
                "dns": {
                    "a_records": ["20.204.91.14"],
                    "cname_records": ["uat-cards-staging.centralindia.cloudapp.azure.com"],
                    "txt_records": [f"v=spf1 include:{d} ~all"],
                    "cloud_provider": "Azure",
                    "cdn_waf": None,
                    "asn": "AS8075 (Microsoft Corporation)",
                },
                "http_tls": {
                    "http_status": 200,
                    "final_url": f"https://uat-cards.{d}/login",
                    "page_title": "AU Sandbox Credit Cards UAT Portal - Sign In",
                    "server_header": "nginx/1.18.0 (Ubuntu)",
                    "x_powered_by": "Express",
                    "response_headers": {
                        "Server": "nginx/1.18.0 (Ubuntu)",
                        "X-Powered-By": "Express",
                        "X-Robots-Tag": "noindex, nofollow",
                        "X-Environment": "uat",
                    },
                    "waf_cdn_detected": None,
                    "favicon_hash": BRAND_FAVICON_MMH3,
                    "tls_metadata": _dv_short_tls(
                        f"uat-cards.{d}",
                        [f"uat-cards.{d}", f"cards-staging.{d}", d],
                        days_to_expiry=11,
                        subject_org="AU Digital Banking Sandbox Limited",
                    ),
                },
                "web_forensics": {
                    "html_body": (
                        f"<html><head><title>AU Credit Cards UAT Portal</title>"
                        f'<script src="/static/jquery-3.5.1.min.js"></script>'
                        f"</head><body><div class='banner'>UAT Environment — Do Not Use Real Credentials</div></body></html>"
                    ),
                    "robots_txt": "User-agent: *\nDisallow: /\nDisallow: /api/v1/internal/card-debug\n",
                },
            }
        )

    return hosts
