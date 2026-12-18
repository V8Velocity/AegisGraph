"""
Passive OpenAPI/Swagger, GraphQL, robots.txt & sitemap.xml Spec Detector.

Strictly passive:
  - Only HTTP GET requests on standard well-known documentation paths
  - Every request is validated through `PassiveGuardrail` (allowlist + rate limiter)
  - Zero fuzzing, zero directory brute-forcing, zero mutating GraphQL queries
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from app.core.guardrails import PassiveGuardrail
from app.models.api_inventory import (
    APIDiscoverySource,
    APIProtocol,
    AuthMechanism,
    ExposureLevel,
)
from app.services.api_inventory.types import DiscoveredAPI
from app.services.classification.env_classifier import detect_non_prod_hostname_env

logger = logging.getLogger(__name__)

OPENAPI_CANDIDATE_PATHS: Tuple[str, ...] = (
    "/openapi.json",
    "/swagger.json",
    "/v3/api-docs",
)

_VERSION_RE = re.compile(r"/(v\d+(?:\.\d+)?)(?:/|$)", re.IGNORECASE)
_API_LIKE_PATH_RE = re.compile(
    r"(?:/api(?:/|$)|/v\d+(?:\.\d+)?/|/graphql|/gql|/soap/|\.asmx\b|\.wsdl\b|/internal/|/partner/|/rest/)",
    re.IGNORECASE,
)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


def extract_api_version(url_or_path: str, fallback_version: Optional[str] = None) -> Optional[str]:
    """Extract semantic or path API version (e.g. 'v1', 'v2', '1.4.0')."""
    m = _VERSION_RE.search(url_or_path)
    if m:
        return m.group(1).lower()
    return fallback_version


def infer_protocol_from_url(url_or_path: str) -> str:
    """Infer API wire protocol from endpoint URL/path structure."""
    lower = url_or_path.lower()
    if "graphql" in lower or "/gql" in lower:
        return APIProtocol.GRAPHQL.value
    if ".asmx" in lower or ".wsdl" in lower or "/soap" in lower:
        return APIProtocol.SOAP.value
    if _API_LIKE_PATH_RE.search(lower):
        return APIProtocol.REST.value
    return APIProtocol.UNKNOWN.value


def infer_exposure_level(endpoint_url: str, source_hostname: str) -> str:
    """Classify exposure level as Internal-Leaked, Partner, or Public."""
    parsed = urlparse(endpoint_url)
    host = (parsed.hostname or source_hostname).lower()
    path = (parsed.path or "").lower()

    if detect_non_prod_hostname_env(host) or any(
        tok in path for tok in ("/internal/", "/private/", "/admin/", "/debug/", "/uat/")
    ):
        return ExposureLevel.INTERNAL_LEAKED.value
    if any(tok in host or tok in path for tok in ("partner", "b2b", "vendor", "dsa", "merchant")):
        return ExposureLevel.PARTNER.value
    return ExposureLevel.PUBLIC.value


def _extract_openapi_auth(spec: Dict[str, Any]) -> str:
    """Inspect OpenAPI 3.x `components.securitySchemes` or Swagger 2.0 `securityDefinitions`."""
    schemes: Dict[str, Any] = {}
    if isinstance(spec.get("components"), dict):
        schemes.update(spec["components"].get("securitySchemes") or {})
    if isinstance(spec.get("securityDefinitions"), dict):
        schemes.update(spec["securityDefinitions"])

    if not schemes:
        return AuthMechanism.NONE_UNAUTHENTICATED.value

    for scheme in schemes.values():
        if not isinstance(scheme, dict):
            continue
        s_type = str(scheme.get("type") or "").lower()
        s_scheme = str(scheme.get("scheme") or "").lower()
        s_in = str(scheme.get("in") or "").lower()
        if s_type in {"oauth2", "openidconnect"} or (s_type == "http" and s_scheme == "bearer"):
            return AuthMechanism.OAUTH2_BEARER.value
        if s_type == "apikey":
            if s_in == "cookie":
                return AuthMechanism.SESSION_COOKIE.value
            return AuthMechanism.API_KEY.value
        if s_type == "http" and s_scheme == "basic":
            return AuthMechanism.BASIC.value
        if s_type == "basic":
            return AuthMechanism.BASIC.value

    return AuthMechanism.UNKNOWN.value


def parse_openapi_spec(
    spec: Dict[str, Any],
    *,
    hostname: str,
    spec_path: str = "/openapi.json",
) -> List[DiscoveredAPI]:
    """Parse an OpenAPI 3.x or Swagger 2.0 JSON document into documented API records."""
    if not isinstance(spec, dict) or not isinstance(spec.get("paths"), dict):
        return []

    base_origin = f"https://{hostname}"
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        srv_url = str(servers[0].get("url") or "").strip()
        if srv_url.startswith("http"):
            base_origin = srv_url.rstrip("/")
        elif srv_url.startswith("/"):
            base_origin = f"https://{hostname}{srv_url.rstrip('/')}"
    elif spec.get("basePath"):
        base_path = str(spec["basePath"]).rstrip("/")
        base_origin = f"https://{hostname}{base_path}"

    info = spec.get("info") if isinstance(spec.get("info"), dict) else {}
    spec_version = str(info.get("version") or "") or None
    spec_title = str(info.get("title") or "OpenAPI Specification")
    default_auth = _extract_openapi_auth(spec)

    discovered: List[DiscoveredAPI] = []
    for raw_path, operations in spec["paths"].items():
        if not isinstance(raw_path, str) or not raw_path.startswith("/"):
            continue
        full_url = f"{base_origin}{raw_path}"
        methods: List[str] = []
        op_auth = default_auth
        if isinstance(operations, dict):
            methods = [
                m.upper()
                for m in operations.keys()
                if m.lower() in {"get", "post", "put", "patch", "delete", "head", "options"}
            ]
            # Check if an individual operation overrides security with [] (unauthenticated)
            for m_key, m_obj in operations.items():
                if isinstance(m_obj, dict) and "security" in m_obj and m_obj["security"] == []:
                    op_auth = AuthMechanism.NONE_UNAUTHENTICATED.value
                    break

        protocol = infer_protocol_from_url(raw_path)
        if protocol == APIProtocol.UNKNOWN.value:
            protocol = APIProtocol.REST.value

        discovered.append(
            DiscoveredAPI(
                endpoint_url=full_url,
                protocol=protocol,
                api_version=extract_api_version(raw_path, fallback_version=spec_version),
                auth_mechanism=op_auth,
                is_documented=True,
                is_shadow_api=False,
                exposure_level=infer_exposure_level(full_url, hostname),
                discovery_source=APIDiscoverySource.OPENAPI_SWAGGER.value,
                evidence_json={
                    "spec_url": f"https://{hostname}{spec_path}",
                    "spec_title": spec_title,
                    "spec_version": spec_version,
                    "http_methods": methods,
                    "path": raw_path,
                    "summary": f"Documented endpoint listed in {spec_path} ({spec_title}).",
                },
                confidence_score=0.98,
            )
        )

    return discovered


def parse_robots_txt(robots_content: str, *, hostname: str) -> List[DiscoveredAPI]:
    """Extract hidden or disallowed API endpoints referenced in robots.txt."""
    discovered: List[DiscoveredAPI] = []
    if not robots_content:
        return discovered

    base_url = f"https://{hostname}/"
    seen = set()
    for line_no, raw_line in enumerate(robots_content.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, value = [part.strip() for part in line.split(":", 1)]
        if directive.lower() not in {"disallow", "allow"} or not value or value == "/":
            continue
        if not _API_LIKE_PATH_RE.search(value):
            continue

        clean_path = value.rstrip("*")
        full_url = urljoin(base_url, clean_path)
        if full_url in seen:
            continue
        seen.add(full_url)

        protocol = infer_protocol_from_url(clean_path)
        if protocol == APIProtocol.UNKNOWN.value:
            protocol = APIProtocol.REST.value

        discovered.append(
            DiscoveredAPI(
                endpoint_url=full_url,
                protocol=protocol,
                api_version=extract_api_version(clean_path),
                auth_mechanism=AuthMechanism.UNKNOWN.value,
                is_documented=False,
                is_shadow_api=True,
                exposure_level=infer_exposure_level(full_url, hostname),
                discovery_source=APIDiscoverySource.ROBOTS_SITEMAP.value,
                evidence_json={
                    "source_url": f"https://{hostname}/robots.txt",
                    "line_number": line_no,
                    "directive": directive,
                    "code_snippet": raw_line.strip()[:200],
                    "summary": f"API-like route '{clean_path}' disclosed in robots.txt line {line_no}.",
                },
                confidence_score=0.72,
            )
        )

    return discovered


def parse_sitemap_xml(sitemap_content: str, *, hostname: str) -> List[DiscoveredAPI]:
    """Extract API/SOAP/GraphQL URLs advertised inside sitemap.xml."""
    discovered: List[DiscoveredAPI] = []
    if not sitemap_content:
        return discovered

    seen = set()
    for loc in _SITEMAP_LOC_RE.findall(sitemap_content):
        if not _API_LIKE_PATH_RE.search(loc):
            continue
        if loc in seen:
            continue
        seen.add(loc)
        protocol = infer_protocol_from_url(loc)
        if protocol == APIProtocol.UNKNOWN.value:
            protocol = APIProtocol.REST.value
        discovered.append(
            DiscoveredAPI(
                endpoint_url=loc,
                protocol=protocol,
                api_version=extract_api_version(loc),
                auth_mechanism=AuthMechanism.UNKNOWN.value,
                is_documented=False,
                is_shadow_api=True,
                exposure_level=infer_exposure_level(loc, hostname),
                discovery_source=APIDiscoverySource.ROBOTS_SITEMAP.value,
                evidence_json={
                    "source_url": f"https://{hostname}/sitemap.xml",
                    "matched_loc": loc,
                    "summary": f"API endpoint '{loc}' enumerated passively from sitemap.xml.",
                },
                confidence_score=0.70,
            )
        )
    return discovered


def parse_graphql_metadata(
    graphql_meta: Dict[str, Any],
    *,
    hostname: str,
) -> Optional[DiscoveredAPI]:
    """Convert passive GraphQL endpoint metadata into a DiscoveredAPI entry."""
    if not graphql_meta:
        return None
    endpoint_url = str(graphql_meta.get("endpoint_url") or f"https://{hostname}/graphql")
    introspection_enabled = bool(graphql_meta.get("introspection_enabled", False))
    auth_mech = str(graphql_meta.get("auth_mechanism") or AuthMechanism.UNKNOWN.value)
    is_documented = bool(graphql_meta.get("is_documented", False))

    return DiscoveredAPI(
        endpoint_url=endpoint_url,
        protocol=APIProtocol.GRAPHQL.value,
        api_version=extract_api_version(endpoint_url),
        auth_mechanism=auth_mech,
        is_documented=is_documented,
        is_shadow_api=not is_documented,
        exposure_level=infer_exposure_level(endpoint_url, hostname),
        discovery_source=APIDiscoverySource.GRAPHQL_SCHEMA.value,
        evidence_json={
            "endpoint_url": endpoint_url,
            "introspection_enabled": introspection_enabled,
            "sample_types": list(graphql_meta.get("sample_types") or [])[:10],
            "summary": (
                f"GraphQL endpoint detected at {endpoint_url} "
                f"(introspection_enabled={introspection_enabled})."
            ),
        },
        confidence_score=0.92 if introspection_enabled else 0.80,
    )


class SpecDetector:
    """Passively probes well-known documentation and metadata endpoints."""

    def __init__(
        self,
        guardrail: PassiveGuardrail,
        *,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.guardrail = guardrail
        self._injected_client = http_client

    async def _safe_get(
        self,
        client: httpx.AsyncClient,
        hostname: str,
        path: str,
    ) -> Optional[httpx.Response]:
        await self.guardrail.prepare_outbound(
            hostname,
            rate_key=f"spec:{hostname}",
            method="GET",
            port=443,
        )
        try:
            resp = await client.get(
                f"https://{hostname}{path}",
                headers=self.guardrail.default_headers,
            )
            return resp
        except Exception as exc:  # noqa: BLE001
            logger.debug("Passive spec fetch failed for https://%s%s: %s", hostname, path, exc)
            return None

    async def collect(
        self,
        hostname: str,
    ) -> Tuple[List[DiscoveredAPI], Optional[str], Optional[str]]:
        """
        Passively inspect OpenAPI/Swagger paths, /graphql, /robots.txt, and /sitemap.xml.
        Returns (discovered_apis, robots_txt_content, sitemap_xml_content).
        """
        normalized = self.guardrail.validate_target(hostname)
        apis: List[DiscoveredAPI] = []
        robots_txt: Optional[str] = None
        sitemap_xml: Optional[str] = None

        async def _run(client: httpx.AsyncClient) -> None:
            nonlocal robots_txt, sitemap_xml

            # 1. OpenAPI / Swagger JSON specs
            for spec_path in OPENAPI_CANDIDATE_PATHS:
                resp = await self._safe_get(client, normalized, spec_path)
                if resp is not None and resp.status_code == 200:
                    try:
                        payload = resp.json()
                        if isinstance(payload, dict) and ("openapi" in payload or "swagger" in payload or "paths" in payload):
                            apis.extend(
                                parse_openapi_spec(payload, hostname=normalized, spec_path=spec_path)
                            )
                            break  # Found active OpenAPI spec for this host
                    except Exception:  # noqa: BLE001
                        continue

            # 2. Passive GET check on /graphql (strictly GET, never mutating POST)
            gql_resp = await self._safe_get(client, normalized, "/graphql")
            if gql_resp is not None and gql_resp.status_code in {200, 400, 401, 403, 405}:
                body_sample = (gql_resp.text or "")[:1024].lower()
                if any(
                    cue in body_sample
                    for cue in ("graphql", "must provide query", "query missing", "playground", "graphiql")
                ):
                    auth = (
                        AuthMechanism.OAUTH2_BEARER.value
                        if gql_resp.status_code in {401, 403}
                        else AuthMechanism.UNKNOWN.value
                    )
                    gql_api = parse_graphql_metadata(
                        {
                            "endpoint_url": f"https://{normalized}/graphql",
                            "introspection_enabled": "graphiql" in body_sample or "playground" in body_sample,
                            "auth_mechanism": auth,
                            "is_documented": False,
                        },
                        hostname=normalized,
                    )
                    if gql_api is not None:
                        apis.append(gql_api)

            # 3. robots.txt
            robots_resp = await self._safe_get(client, normalized, "/robots.txt")
            if robots_resp is not None and robots_resp.status_code == 200 and robots_resp.text:
                robots_txt = robots_resp.text[:65536]
                apis.extend(parse_robots_txt(robots_txt, hostname=normalized))

            # 4. sitemap.xml
            sitemap_resp = await self._safe_get(client, normalized, "/sitemap.xml")
            if sitemap_resp is not None and sitemap_resp.status_code == 200 and sitemap_resp.text:
                sitemap_xml = sitemap_resp.text[:131072]
                apis.extend(parse_sitemap_xml(sitemap_xml, hostname=normalized))

        if self._injected_client is not None:
            await _run(self._injected_client)
        else:
            async with httpx.AsyncClient(
                timeout=self.guardrail.http_timeout_seconds,
                follow_redirects=True,
                max_redirects=2,
                verify=False,
            ) as client:
                await _run(client)

        return apis, robots_txt, sitemap_xml
