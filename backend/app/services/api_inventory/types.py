"""Shared typed models for Phase 2 passive API discovery & web forensics."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class JSBundleArtifact:
    """Captured publicly referenced JavaScript bundle."""

    script_url: str
    content: str


@dataclass
class WebForensicsBundle:
    """Optional offline or live passive web artifacts used by Phase 2 analyzers."""

    html_body: Optional[str] = None
    response_headers: Dict[str, str] = field(default_factory=dict)
    csp_header: Optional[str] = None
    robots_txt: Optional[str] = None
    sitemap_xml: Optional[str] = None
    openapi_specs: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    graphql_introspection: Optional[Dict[str, Any]] = None
    js_bundles: List[JSBundleArtifact] = field(default_factory=list)


@dataclass
class DiscoveredAPI:
    """Normalized discovered API candidate prior to DB persistence."""

    endpoint_url: str
    protocol: str
    api_version: Optional[str]
    auth_mechanism: str
    is_documented: bool
    is_shadow_api: bool
    exposure_level: str
    discovery_source: str
    evidence_json: Dict[str, Any] = field(default_factory=dict)
    confidence_score: float = 0.0
