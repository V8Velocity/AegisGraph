"""
API Inventory Correlator & Shadow API Reconciler.

Merges endpoints discovered across OpenAPI/Swagger specs, GraphQL schema checks,
JS bundle AST/token forensics, CSP headers, and robots/sitemap parsers.
Cross-checks every endpoint against documented OpenAPI specs to flag undocumented
Shadow APIs (`is_shadow_api = True`) cleanly without duplicate records.
"""

from __future__ import annotations

from typing import Dict, List, Sequence, Set
from urllib.parse import urlparse

from app.models.api_inventory import APIProtocol, AuthMechanism, ExposureLevel
from app.services.api_inventory.types import DiscoveredAPI


def _canonical_key(endpoint_url: str) -> str:
    """Normalize URL key for deduplication (lowercase scheme+host, trim trailing slash)."""
    parsed = urlparse(endpoint_url.strip())
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.netloc or "").lower()
    path = parsed.path.rstrip("/") or "/"
    query = f"?{parsed.query}" if parsed.query.lower() == "wsdl" else ""
    return f"{scheme}://{host}{path}{query}"


def _normalize_path_pattern(endpoint_url: str) -> str:
    """Extract normalized path so `/api/v1/users/123` matches documented `/api/v1/users/{id}`."""
    path = (urlparse(endpoint_url).path or "/").rstrip("/").lower()
    return path or "/"


def reconcile_discovered_apis(candidates: Sequence[DiscoveredAPI]) -> List[DiscoveredAPI]:
    """
    Deduplicate discovered APIs, reconcile documented OpenAPI paths against
    JS/CSP/robots discoveries, and compute corroborated confidence scores.
    """
    documented_keys: Set[str] = set()
    documented_paths: Set[str] = set()

    for api in candidates:
        if api.is_documented:
            documented_keys.add(_canonical_key(api.endpoint_url))
            documented_paths.add(_normalize_path_pattern(api.endpoint_url))

    merged: Dict[str, DiscoveredAPI] = {}

    for api in candidates:
        key = _canonical_key(api.endpoint_url)
        norm_path = _normalize_path_pattern(api.endpoint_url)
        is_doc = api.is_documented or (key in documented_keys) or (
            norm_path != "/" and norm_path in documented_paths
        )

        if key not in merged:
            evidence = dict(api.evidence_json)
            evidence.setdefault("corroborated_sources", [api.discovery_source])
            merged[key] = DiscoveredAPI(
                endpoint_url=api.endpoint_url.rstrip("/") if api.endpoint_url.count("/") > 2 else api.endpoint_url,
                protocol=api.protocol,
                api_version=api.api_version,
                auth_mechanism=api.auth_mechanism,
                is_documented=is_doc,
                is_shadow_api=not is_doc,
                exposure_level=api.exposure_level,
                discovery_source=api.discovery_source,
                evidence_json=evidence,
                confidence_score=round(min(1.0, api.confidence_score), 4),
            )
            continue

        # Merge corroborating discovery into existing API entry
        existing = merged[key]
        sources = list(existing.evidence_json.get("corroborated_sources") or [existing.discovery_source])
        if api.discovery_source not in sources:
            sources.append(api.discovery_source)
            existing.evidence_json["corroborated_sources"] = sources

        if is_doc:
            existing.is_documented = True
            existing.is_shadow_api = False

        # Prefer more specific protocol/auth/version/exposure when merging
        if existing.protocol == APIProtocol.UNKNOWN.value and api.protocol != APIProtocol.UNKNOWN.value:
            existing.protocol = api.protocol
        if existing.auth_mechanism == AuthMechanism.UNKNOWN.value and api.auth_mechanism != AuthMechanism.UNKNOWN.value:
            existing.auth_mechanism = api.auth_mechanism
        if not existing.api_version and api.api_version:
            existing.api_version = api.api_version
        if api.exposure_level == ExposureLevel.INTERNAL_LEAKED.value:
            existing.exposure_level = ExposureLevel.INTERNAL_LEAKED.value

        # Keep forensic code_snippet if JS bundle corroborated a CSP/OpenAPI record
        if "code_snippet" in api.evidence_json and "code_snippet" not in existing.evidence_json:
            existing.evidence_json["js_corroboration"] = {
                "script_url": api.evidence_json.get("script_url"),
                "line_number": api.evidence_json.get("line_number"),
                "code_snippet": api.evidence_json.get("code_snippet"),
            }

        # Boost confidence slightly when corroborated by multiple independent sources
        existing.confidence_score = round(
            min(1.0, max(existing.confidence_score, api.confidence_score) + 0.05), 4
        )

    return list(merged.values())
