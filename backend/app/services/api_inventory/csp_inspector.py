"""
Passive Content-Security-Policy (CSP) Header Inspector.

Parses `Content-Security-Policy` (and `Content-Security-Policy-Report-Only`)
directives (`connect-src`, `script-src`, `frame-src`) to uncover hidden API
backends, undocumented external endpoints, partner gateways, and leaked
non-production hosts without sending any extra network probes.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Set
from urllib.parse import urlparse

from app.models.api_inventory import (
    APIDiscoverySource,
    APIProtocol,
    AuthMechanism,
    ExposureLevel,
)
from app.services.api_inventory.spec_detector import (
    extract_api_version,
    infer_exposure_level,
    infer_protocol_from_url,
)
from app.services.api_inventory.types import DiscoveredAPI
from app.services.classification.env_classifier import detect_non_prod_hostname_env

_INSPECTED_DIRECTIVES = ("connect-src", "script-src", "frame-src")

_CSP_KEYWORDS_TO_SKIP = {
    "'self'",
    "'none'",
    "'unsafe-inline'",
    "'unsafe-eval'",
    "'strict-dynamic'",
    "'report-sample'",
    "data:",
    "blob:",
    "filesystem:",
    "mediastream:",
    "https:",
    "http:",
    "wss:",
    "ws:",
    "*",
}

_DOMAIN_TOKEN_RE = re.compile(
    r"^(?:(?:https?|wss?)://)?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d{2,5})?(?:/[^\s;]*)?$",
    re.IGNORECASE,
)


def parse_csp_directives(csp_header: str) -> Dict[str, List[str]]:
    """Parse a raw Content-Security-Policy string into {directive: [sources]}."""
    directives: Dict[str, List[str]] = {}
    if not csp_header:
        return directives

    for segment in csp_header.split(";"):
        part = segment.strip()
        if not part:
            continue
        tokens = part.split()
        if not tokens:
            continue
        directive_name = tokens[0].lower()
        sources = tokens[1:]
        directives.setdefault(directive_name, []).extend(sources)

    return directives


def _normalize_csp_source(token: str) -> Optional[str]:
    cleaned = token.strip().rstrip(",")
    lower = cleaned.lower()
    if (
        not cleaned
        or lower in _CSP_KEYWORDS_TO_SKIP
        or lower.startswith("'nonce-")
        or lower.startswith("'sha256-")
        or lower.startswith("'sha384-")
        or lower.startswith("'sha512-")
    ):
        return None

    if not _DOMAIN_TOKEN_RE.match(cleaned):
        return None

    if not lower.startswith(("http://", "https://", "ws://", "wss://")):
        return f"https://{cleaned}"
    return cleaned


def inspect_csp_header(
    csp_header: Optional[str],
    *,
    source_hostname: str,
    header_name: str = "Content-Security-Policy",
) -> List[DiscoveredAPI]:
    """
    Extract external API backends and undocumented endpoints disclosed by CSP
    `connect-src`, `script-src`, and `frame-src` directives.
    """
    if not csp_header:
        return []

    directives = parse_csp_directives(csp_header)
    discovered: List[DiscoveredAPI] = []
    seen_endpoints: Set[str] = set()

    for directive in _INSPECTED_DIRECTIVES:
        for raw_source in directives.get(directive, []):
            normalized_url = _normalize_csp_source(raw_source)
            if not normalized_url:
                continue

            parsed = urlparse(normalized_url)
            target_host = (parsed.hostname or "").lower().lstrip("*.")
            if not target_host or target_host == source_hostname.lower():
                continue

            # For script-src/frame-src, only record if it looks like an API/partner/non-prod host
            # For connect-src (XHR/Fetch/WebSocket backends), record all concrete external endpoints!
            leaked_env = detect_non_prod_hostname_env(target_host)
            looks_like_api = (
                directive == "connect-src"
                or "api" in target_host
                or "graphql" in normalized_url.lower()
                or leaked_env is not None
                or "partner" in target_host
                or "gateway" in target_host
            )
            if not looks_like_api:
                continue

            if normalized_url in seen_endpoints:
                continue
            seen_endpoints.add(normalized_url)

            protocol = infer_protocol_from_url(normalized_url)
            if protocol == APIProtocol.UNKNOWN.value:
                protocol = APIProtocol.REST.value if directive == "connect-src" else APIProtocol.UNKNOWN.value

            exposure = infer_exposure_level(normalized_url, source_hostname)
            if leaked_env is not None:
                exposure = ExposureLevel.INTERNAL_LEAKED.value

            confidence = 0.86 if directive == "connect-src" else 0.74
            summary = (
                f"CSP `{directive}` header on {source_hostname} permits browser connections "
                f"to external backend '{normalized_url}'."
            )
            if leaked_env is not None:
                summary = (
                    f"CSP `{directive}` on {source_hostname} leaks {leaked_env} backend "
                    f"'{normalized_url}'."
                )

            discovered.append(
                DiscoveredAPI(
                    endpoint_url=normalized_url,
                    protocol=protocol,
                    api_version=extract_api_version(normalized_url),
                    auth_mechanism=AuthMechanism.UNKNOWN.value,
                    is_documented=False,
                    is_shadow_api=True,
                    exposure_level=exposure,
                    discovery_source=APIDiscoverySource.CSP_HEADER.value,
                    evidence_json={
                        "header_name": header_name,
                        "csp_directive": directive,
                        "matched_token": raw_source,
                        "raw_header_excerpt": csp_header[:300],
                        "leaked_non_prod_host": leaked_env is not None,
                        "leaked_environment": leaked_env,
                        "summary": summary,
                    },
                    confidence_score=confidence,
                )
            )

    return discovered
