"""Unit tests for Phase 2 Passive API Inventory, JS Bundle Forensics & CSP Inspector."""

from __future__ import annotations

import httpx
import pytest

from app.core.guardrails import PassiveGuardrail, ScanMode, TargetAllowlist
from app.models.api_inventory import (
    APIDiscoverySource,
    APIProtocol,
    AuthMechanism,
    ExposureLevel,
)
from app.services.api_inventory.correlator import reconcile_discovered_apis
from app.services.api_inventory.csp_inspector import inspect_csp_header
from app.services.api_inventory.js_ast_hunter import (
    JSASTHunter,
    analyze_js_bundle,
    extract_script_urls,
)
from app.services.api_inventory.spec_detector import (
    parse_openapi_spec,
    parse_robots_txt,
    parse_sitemap_xml,
)


def test_minified_js_bundle_extracts_rest_graphql_soap_and_leaked_uat_with_evidence() -> None:
    minified_bundle = (
        "var a=1;function submitLead(){return fetch('/api/v2/leads/quick-apply',"
        "{method:'POST',headers:{'X-API-Key':'pub-key-1'}})}function cardOffers(tok){"
        "return fetch('https://uat-api.aubank.in/v1/cards/offers',{headers:{Authorization:'Bearer '+tok}})}"
        "const q=()=>fetch('https://api.aubank.in/graphql',{method:'POST',body:JSON.stringify("
        "{operationName:'GetCards',query:'query GetCards{cards{id}}'})});"
        "function keepAlive(){return fetch('/api/v1/session/keepalive',{credentials:'include'})}"
        "var wsdl='https://netbanking.aubank.in/services/NeftSettlement.asmx';"
    )

    apis = analyze_js_bundle(
        minified_bundle,
        script_url="https://aubank.in/static/js/app.a8f31c.min.js",
        source_hostname="aubank.in",
    )
    by_url = {api.endpoint_url: api for api in apis}

    # 1. Hardcoded REST route with API Key auth
    lead_api = by_url["https://aubank.in/api/v2/leads/quick-apply"]
    assert lead_api.protocol == APIProtocol.REST.value
    assert lead_api.api_version == "v2"
    assert lead_api.auth_mechanism == AuthMechanism.API_KEY.value
    assert lead_api.is_shadow_api is True
    assert lead_api.evidence_json["script_filename"] == "app.a8f31c.min.js"
    assert lead_api.evidence_json["line_number"] == 1
    assert "/api/v2/leads/quick-apply" in lead_api.evidence_json["code_snippet"]

    # 2. Leaked UAT backend host inside production JS bundle with Bearer token
    uat_api = by_url["https://uat-api.aubank.in/v1/cards/offers"]
    assert uat_api.protocol == APIProtocol.REST.value
    assert uat_api.api_version == "v1"
    assert uat_api.auth_mechanism == AuthMechanism.OAUTH2_BEARER.value
    assert uat_api.exposure_level == ExposureLevel.INTERNAL_LEAKED.value
    assert uat_api.evidence_json["leaked_non_prod_host"] is True
    assert uat_api.evidence_json["leaked_environment"] == "UAT"

    # 3. GraphQL endpoint
    gql_api = by_url["https://api.aubank.in/graphql"]
    assert gql_api.protocol == APIProtocol.GRAPHQL.value

    # 4. Session Cookie auth
    sess_api = by_url["https://aubank.in/api/v1/session/keepalive"]
    assert sess_api.auth_mechanism == AuthMechanism.SESSION_COOKIE.value

    # 5. Legacy SOAP .asmx endpoint
    soap_api = by_url["https://netbanking.aubank.in/services/NeftSettlement.asmx"]
    assert soap_api.protocol == APIProtocol.SOAP.value


@pytest.mark.asyncio
async def test_js_ast_hunter_enforces_allowlist_and_fetches_only_authorized_bundles() -> None:
    allowlist = TargetAllowlist(
        org_scope=["aubank.in", "*.aubank.in"],
        global_scope=["aubank.in", "*.aubank.in"],
    )
    guardrail = PassiveGuardrail(allowlist=allowlist, mode=ScanMode.SNAPSHOT_REPLAY)

    html = """
    <html>
      <head>
        <script src="/static/bundle.js"></script>
        <script src="https://unauthorized-tracker.example/evil.js"></script>
      </head>
      <body>
        <script>fetch('/api/v1/inline/config');</script>
      </body>
    </html>
    """
    assert len(extract_script_urls(html, "https://aubank.in/")) == 2

    fetched_urls = []

    def _handler(request: httpx.Request) -> httpx.Response:
        fetched_urls.append(str(request.url))
        return httpx.Response(
            200,
            text="fetch('https://sandbox-kyc.aubank.in/v1/verify', {headers: {'X-API-Key': 'test'}});",
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(_handler)) as mock_client:
        hunter = JSASTHunter(guardrail, http_client=mock_client)
        apis, bundles = await hunter.collect_from_html(hostname="aubank.in", html_body=html)

    # Only allowlisted aubank.in bundle was fetched; unauthorized-tracker.example was skipped!
    assert fetched_urls == ["https://aubank.in/static/bundle.js"]
    assert len(bundles) == 1
    urls = {a.endpoint_url for a in apis}
    assert "https://aubank.in/api/v1/inline/config" in urls
    assert "https://sandbox-kyc.aubank.in/v1/verify" in urls


def test_csp_inspector_discovers_connect_src_and_leaked_non_prod_backends() -> None:
    csp = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline' https://aubank.in; "
        "connect-src 'self' https://api.aubank.in https://uat-api.aubank.in/v1/cards https://partner-gw.aubank.in; "
        "frame-src 'self' https://partner-kyc.aubank.in"
    )
    apis = inspect_csp_header(csp, source_hostname="aubank.in")
    by_url = {a.endpoint_url: a for a in apis}

    assert "https://api.aubank.in" in by_url
    assert by_url["https://api.aubank.in"].discovery_source == APIDiscoverySource.CSP_HEADER.value
    assert by_url["https://api.aubank.in"].evidence_json["csp_directive"] == "connect-src"

    assert "https://uat-api.aubank.in/v1/cards" in by_url
    assert by_url["https://uat-api.aubank.in/v1/cards"].exposure_level == ExposureLevel.INTERNAL_LEAKED.value
    assert by_url["https://uat-api.aubank.in/v1/cards"].evidence_json["leaked_non_prod_host"] is True

    assert "https://partner-kyc.aubank.in" in by_url
    assert by_url["https://partner-kyc.aubank.in"].exposure_level == ExposureLevel.PARTNER.value


def test_spec_parsers_and_shadow_api_reconciliation() -> None:
    spec = {
        "openapi": "3.0.3",
        "info": {"title": "AU Open API", "version": "1.0"},
        "servers": [{"url": "https://api.aubank.in"}],
        "components": {"securitySchemes": {"BearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/v1/branches": {"get": {"security": []}},
            "/v1/accounts/balance": {"get": {}},
        },
    }
    doc_apis = parse_openapi_spec(spec, hostname="api.aubank.in")
    assert len(doc_apis) == 2

    robots_apis = parse_robots_txt(
        "User-agent: *\nDisallow: /api/v1/internal/debug\nDisallow: /images/\n",
        hostname="api.aubank.in",
    )
    assert len(robots_apis) == 1
    assert robots_apis[0].endpoint_url == "https://api.aubank.in/api/v1/internal/debug"

    sitemap_apis = parse_sitemap_xml(
        "<urlset><url><loc>https://api.aubank.in/v1/branches</loc></url>"
        "<url><loc>https://api.aubank.in/soap/Legacy.wsdl</loc></url></urlset>",
        hostname="api.aubank.in",
    )
    assert len(sitemap_apis) == 2

    reconciled = {a.endpoint_url: a for a in reconcile_discovered_apis([*doc_apis, *robots_apis, *sitemap_apis])}

    # /v1/branches is documented in OpenAPI -> NOT a Shadow API even though also seen in sitemap
    branches = reconciled["https://api.aubank.in/v1/branches"]
    assert branches.is_documented is True
    assert branches.is_shadow_api is False
    assert branches.auth_mechanism == AuthMechanism.NONE_UNAUTHENTICATED.value

    # /v1/accounts/balance inherits Bearer auth from OpenAPI securitySchemes
    balance = reconciled["https://api.aubank.in/v1/accounts/balance"]
    assert balance.is_documented is True
    assert balance.auth_mechanism == AuthMechanism.OAUTH2_BEARER.value

    # /api/v1/internal/debug & /soap/Legacy.wsdl are undocumented -> Shadow APIs
    assert reconciled["https://api.aubank.in/api/v1/internal/debug"].is_shadow_api is True
    assert reconciled["https://api.aubank.in/soap/Legacy.wsdl"].is_shadow_api is True
    assert reconciled["https://api.aubank.in/soap/Legacy.wsdl"].protocol == APIProtocol.SOAP.value
