"""
Passive JavaScript Bundle Forensics & Lightweight JS AST/Token Hunter.

Extracts publicly linked `<script src="...">` bundles (strictly bounded by
bundle count and byte size and validated through `PassiveGuardrail`), tokenizes
string/template literals and call sites (working seamlessly on both formatted
and single-line minified bundles), and extracts:
  - Hardcoded REST routes (`/api/v1/...`, `/v2/...`, etc.)
  - GraphQL endpoints & operations
  - SOAP `.asmx` / `.wsdl` references
  - Leaked non-production backend hostnames (e.g. `https://uat-api.aubank.in/v1/cards`)
  - Authentication hints (`Authorization: Bearer`, `X-API-Key`, `credentials: 'include'`, `Basic`)

Every discovered Shadow API stores the exact `script_url`, `script_filename`,
`line_number`, and a clean `code_snippet` excerpt inside `evidence_json`.
"""

from __future__ import annotations

import logging
import re
from pathlib import PurePosixPath
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from app.core.guardrails import PassiveGuardrail
from app.models.api_inventory import (
    APIDiscoverySource,
    APIProtocol,
    AuthMechanism,
    ExposureLevel,
)
from app.services.api_inventory.spec_detector import (
    extract_api_version,
    infer_exposure_level,
)
from app.services.api_inventory.types import DiscoveredAPI, JSBundleArtifact
from app.services.classification.env_classifier import detect_non_prod_hostname_env

logger = logging.getLogger(__name__)

MAX_JS_BUNDLES_PER_HOST = 5
MAX_JS_BUNDLE_BYTES = 512_000  # 512 KB cap per script bundle

_SCRIPT_SRC_RE = re.compile(
    r"""<script\b[^>]*?\bsrc\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)

# Lightweight JS lexical string/template literal tokenizer (handles escaped quotes)
_JS_STRING_TOKEN_RE = re.compile(
    r"""(?:"((?:\\.|[^"\\\r\n]){3,500})"|'((?:\\.|[^'\\\r\n]){3,500})'|`((?:\\.|[^`\\]){3,500})`)"""
)

# Full URL matching API / GraphQL / SOAP / non-prod backend hosts
_FULL_API_URL_RE = re.compile(
    r"^https?://[a-z0-9.-]+\.[a-z]{2,}(?::\d{2,5})?(?:/[^\s\"'`<>]*)?$",
    re.IGNORECASE,
)

# Relative API routes inside JS literals
_RELATIVE_API_PATH_RE = re.compile(
    r"^/(?:api(?:/[a-z0-9._:${}-]+)+|v\d+(?:\.\d+)?/[a-z0-9._:${}-]+(?:/[a-z0-9._:${}-]+)*|graphql(?:/[a-z0-9._-]+)?|gql(?:/[a-z0-9._-]+)?|internal/[a-z0-9._/${}-]+|partner/[a-z0-9._/${}-]+|rest/[a-z0-9._/${}-]+|[a-z0-9._/-]+\.(?:asmx|wsdl)(?:\?wsdl)?)$",
    re.IGNORECASE,
)

# Ignore common static/asset/vendor URLs so we don't flag fonts or analytics as APIs
_IGNORED_EXTENSIONS = (
    ".js",
    ".css",
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".map",
    ".webp",
)
_IGNORED_HOSTS = (
    "www.w3.org",
    "schemas.xmlsoap.org",
    "fonts.googleapis.com",
    "fonts.gstatic.com",
    "cdnjs.cloudflare.com",
    "unpkg.com",
    "cdn.jsdelivr.net",
)

# Auth hint patterns evaluated in local AST/call-site context window
_AUTH_HINT_PATTERNS: List[Tuple[re.Pattern[str], str, str]] = [
    (
        re.compile(r"(?:authorization|auth)\s*[:=]\s*['\"`]?bearer\b|bearer\s+\$\{", re.IGNORECASE),
        AuthMechanism.OAUTH2_BEARER.value,
        "Authorization: Bearer token header detected",
    ),
    (
        re.compile(r"['\"`]?(?:x-api-key|api-key|x-auth-token|apikey)['\"`]?\s*[:=]", re.IGNORECASE),
        AuthMechanism.API_KEY.value,
        "API Key header (X-API-Key / apiKey) detected",
    ),
    (
        re.compile(r"credentials\s*:\s*['\"]include['\"]|withCredentials\s*:\s*true", re.IGNORECASE),
        AuthMechanism.SESSION_COOKIE.value,
        "Cookie-based session credentials (credentials:'include' / withCredentials:true) detected",
    ),
    (
        re.compile(r"authorization\s*[:=]\s*['\"`]?basic\b", re.IGNORECASE),
        AuthMechanism.BASIC.value,
        "HTTP Basic Authorization header detected",
    ),
]

_GRAPHQL_CONTEXT_RE = re.compile(
    r"\b(?:operationName|query\s+[A-Za-z0-9_]+\s*\(|mutation\s+[A-Za-z0-9_]+\s*\(|gql`)\b",
    re.IGNORECASE,
)
_SOAP_CONTEXT_RE = re.compile(
    r"(?:\.asmx\b|\.wsdl\b|soapaction|soap:envelope|/soap/)",
    re.IGNORECASE,
)


def _extract_call_context(js_code: str, start: int, end: int) -> str:
    """
    Extract the bounded JS statement/call-site surrounding a string literal
    without bleeding across neighboring minified functions or statements.
    """
    # Walk backward to start of current statement or enclosing function
    back_limit = max(0, start - 120)
    left = back_limit
    for idx in range(start - 1, back_limit - 1, -1):
        ch = js_code[idx]
        if ch in ";\n":
            left = idx + 1
            break
        if ch == "}" and idx < start - 1:
            left = idx + 1
            break

    # Walk forward respecting balanced () and {} of the current call expression
    fwd_limit = min(len(js_code), end + 260)
    right = fwd_limit
    paren_depth = 0
    brace_depth = 0
    for idx in range(end, fwd_limit):
        ch = js_code[idx]
        if ch == "(":
            paren_depth += 1
        elif ch == ")":
            if paren_depth == 0:
                right = idx + 1
                break
            paren_depth -= 1
        elif ch == "{":
            brace_depth += 1
        elif ch == "}":
            if brace_depth == 0:
                right = idx
                break
            brace_depth -= 1
        elif ch == ";" and paren_depth == 0 and brace_depth == 0:
            right = idx + 1
            break

    return js_code[left:right]


def extract_script_urls(html_body: str, base_url: str) -> List[str]:
    """Extract normalized, deduplicated `<script src='...'>` URLs from HTML."""
    if not html_body:
        return []
    urls: List[str] = []
    seen: Set[str] = set()
    for match in _SCRIPT_SRC_RE.findall(html_body):
        raw_src = match.strip()
        if not raw_src or raw_src.startswith("data:") or raw_src.startswith("javascript:"):
            continue
        resolved = urljoin(base_url, raw_src)
        if resolved not in seen:
            seen.add(resolved)
            urls.append(resolved)
    return urls


def _build_code_excerpt(js_code: str, start: int, end: int, radius: int = 85) -> Tuple[int, str]:
    """
    Compute 1-based line number and a clean, bounded single-line code excerpt
    centered around the matched literal (works cleanly on minified 1-line bundles!).
    """
    line_number = js_code.count("\n", 0, start) + 1
    line_start = js_code.rfind("\n", 0, start) + 1
    line_end = js_code.find("\n", end)
    if line_end == -1:
        line_end = len(js_code)

    raw_line = js_code[line_start:line_end]
    if len(raw_line) <= 220:
        return line_number, raw_line.strip()

    # For long minified single lines, slice a tight window around the match
    win_start = max(line_start, start - radius)
    win_end = min(line_end, end + radius)
    prefix = "..." if win_start > line_start else ""
    suffix = "..." if win_end < line_end else ""
    snippet = js_code[win_start:win_end].replace("\r", " ").replace("\n", " ").strip()
    return line_number, f"{prefix}{snippet}{suffix}"


def _detect_auth_in_context(context_window: str) -> Tuple[str, Optional[str]]:
    for pattern, mech, note in _AUTH_HINT_PATTERNS:
        m = pattern.search(context_window)
        if m:
            return mech, f"{note} ('{m.group(0).strip()}')"
    return AuthMechanism.UNKNOWN.value, None


def _is_valid_api_candidate(literal: str) -> bool:
    """Determine whether a JS string literal looks like an API URL or route."""
    cleaned = literal.strip()
    if not cleaned or len(cleaned) < 4:
        return False

    lower = cleaned.lower()
    path_only = urlparse(cleaned).path.lower() if "://" in cleaned else lower.split("?", 1)[0]
    if any(path_only.endswith(ext) for ext in _IGNORED_EXTENSIONS):
        return False

    if _FULL_API_URL_RE.match(cleaned):
        parsed = urlparse(cleaned)
        host = (parsed.hostname or "").lower()
        if host in _IGNORED_HOSTS:
            return False
        # Accept if URL path looks like an API OR if hostname is a leaked non-prod/API host
        if (
            _RELATIVE_API_PATH_RE.match(parsed.path or "")
            or "graphql" in lower
            or ".asmx" in lower
            or ".wsdl" in lower
            or "/api" in lower
            or "/v1/" in lower
            or "/v2/" in lower
            or "/v3/" in lower
            or detect_non_prod_hostname_env(host) is not None
            or host.startswith("api.")
            or "-api." in host
        ):
            return True
        return False

    if _RELATIVE_API_PATH_RE.match(cleaned.split("?", 1)[0]):
        return True

    return False


def analyze_js_bundle(
    js_code: str,
    *,
    script_url: str,
    source_hostname: str,
) -> List[DiscoveredAPI]:
    """
    Analyze a JavaScript bundle (formatted or minified) and return discovered
    API candidates with exact script filename, line number, and code-line excerpt.
    """
    if not js_code:
        return []

    parsed_script = urlparse(script_url)
    script_filename = PurePosixPath(parsed_script.path).name or script_url
    base_origin = f"https://{source_hostname}"
    discovered: List[DiscoveredAPI] = []
    seen_urls: Set[str] = set()

    for match in _JS_STRING_TOKEN_RE.finditer(js_code):
        raw_literal = match.group(1) or match.group(2) or match.group(3) or ""
        # Handle template literals like `${API_BASE}/api/v1/cards` by stripping leading `${...}`
        candidate = re.sub(r"^\$\{[^}]+\}", "", raw_literal.strip())
        if not _is_valid_api_candidate(candidate):
            continue

        # Clean dynamic trailing template expressions (e.g. `/api/v1/cards/${id}` -> `/api/v1/cards/{param}`)
        normalized_candidate = re.sub(r"\$\{([^}]+)\}", r"{\1}", candidate)
        full_url = (
            normalized_candidate
            if normalized_candidate.startswith(("http://", "https://"))
            else f"{base_origin}{normalized_candidate}"
        )

        # Strip query params except ?wsdl for cleaner canonical endpoint keys
        if "?" in full_url and not full_url.lower().endswith("?wsdl"):
            full_url = full_url.split("?", 1)[0]

        if full_url in seen_urls:
            continue
        seen_urls.add(full_url)

        # Inspect enclosing JS call/statement context (avoids minified cross-function bleed)
        context_window = _extract_call_context(js_code, match.start(), match.end())

        auth_mech, auth_hint = _detect_auth_in_context(context_window)

        # Protocol inference combining URL + local AST context
        lower_url = full_url.lower()
        if "graphql" in lower_url or "/gql" in lower_url or _GRAPHQL_CONTEXT_RE.search(context_window):
            protocol = APIProtocol.GRAPHQL.value
        elif _SOAP_CONTEXT_RE.search(lower_url) or _SOAP_CONTEXT_RE.search(context_window):
            protocol = APIProtocol.SOAP.value
        else:
            protocol = APIProtocol.REST.value

        target_host = (urlparse(full_url).hostname or source_hostname).lower()
        leaked_env = detect_non_prod_hostname_env(target_host)
        is_leaked_non_prod = (
            leaked_env is not None and target_host != source_hostname.lower()
        )

        exposure = infer_exposure_level(full_url, source_hostname)
        if is_leaked_non_prod:
            exposure = ExposureLevel.INTERNAL_LEAKED.value

        line_no, code_snippet = _build_code_excerpt(js_code, match.start(), match.end())
        confidence = 0.90 if (is_leaked_non_prod or auth_hint is not None) else 0.84

        summary = (
            f"Discovered {protocol} endpoint '{full_url}' inside JS bundle '{script_filename}' "
            f"(line {line_no})."
        )
        if is_leaked_non_prod:
            summary = (
                f"LEAKED {leaked_env} API: Production/public JS bundle '{script_filename}' "
                f"(line {line_no}) hardcodes non-production backend '{full_url}'."
            )

        discovered.append(
            DiscoveredAPI(
                endpoint_url=full_url,
                protocol=protocol,
                api_version=extract_api_version(full_url),
                auth_mechanism=auth_mech,
                is_documented=False,
                is_shadow_api=True,
                exposure_level=exposure,
                discovery_source=APIDiscoverySource.JS_AST_BUNDLE.value,
                evidence_json={
                    "script_url": script_url,
                    "script_filename": script_filename,
                    "line_number": line_no,
                    "code_snippet": code_snippet,
                    "matched_literal": candidate,
                    "auth_hint": auth_hint,
                    "leaked_non_prod_host": is_leaked_non_prod,
                    "leaked_environment": leaked_env if is_leaked_non_prod else None,
                    "summary": summary,
                },
                confidence_score=confidence,
            )
        )

    return discovered


class JSASTHunter:
    """Passively fetches allowlisted `<script src>` bundles and runs JS API forensics."""

    def __init__(
        self,
        guardrail: PassiveGuardrail,
        *,
        http_client: Optional[httpx.AsyncClient] = None,
        max_bundles: int = MAX_JS_BUNDLES_PER_HOST,
        max_bytes: int = MAX_JS_BUNDLE_BYTES,
    ) -> None:
        self.guardrail = guardrail
        self._injected_client = http_client
        self.max_bundles = max_bundles
        self.max_bytes = max_bytes

    async def collect_from_html(
        self,
        *,
        hostname: str,
        html_body: str,
    ) -> Tuple[List[DiscoveredAPI], List[JSBundleArtifact]]:
        """Extract `<script src>` URLs, fetch allowlisted bundles safely, and analyze them."""
        normalized = self.guardrail.validate_target(hostname)
        script_urls = extract_script_urls(html_body, f"https://{normalized}/")

        apis: List[DiscoveredAPI] = []
        fetched_bundles: List[JSBundleArtifact] = []

        # Also inspect inline <script> blocks inside the landing HTML without extra requests
        inline_scripts = re.findall(
            r"<script(?![^>]*\bsrc\b)[^>]*>(.*?)</script>",
            html_body or "",
            re.IGNORECASE | re.DOTALL,
        )
        for idx, inline_code in enumerate(inline_scripts[:5], start=1):
            if inline_code.strip():
                apis.extend(
                    analyze_js_bundle(
                        inline_code,
                        script_url=f"https://{normalized}/#inline-script-{idx}",
                        source_hostname=normalized,
                    )
                )

        # Filter external script URLs strictly through TargetAllowlist
        allowed_scripts: List[str] = []
        for s_url in script_urls:
            script_host = urlparse(s_url).hostname or ""
            ok, _ = self.guardrail.allowlist.is_allowed(script_host)
            if ok:
                allowed_scripts.append(s_url)
            if len(allowed_scripts) >= self.max_bundles:
                break

        async def _fetch_all(client: httpx.AsyncClient) -> None:
            for s_url in allowed_scripts:
                s_host = urlparse(s_url).hostname or normalized
                await self.guardrail.prepare_outbound(
                    s_host,
                    rate_key=f"js:{s_host}",
                    method="GET",
                    port=443,
                )
                try:
                    resp = await client.get(s_url, headers=self.guardrail.default_headers)
                    if resp.status_code != 200 or not resp.content:
                        continue
                    raw_text = resp.content[: self.max_bytes].decode("utf-8", errors="ignore")
                    fetched_bundles.append(JSBundleArtifact(script_url=s_url, content=raw_text))
                    apis.extend(
                        analyze_js_bundle(
                            raw_text,
                            script_url=s_url,
                            source_hostname=normalized,
                        )
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.debug("JS bundle fetch skipped for %s: %s", s_url, exc)

        if allowed_scripts:
            if self._injected_client is not None:
                await _fetch_all(self._injected_client)
            else:
                async with httpx.AsyncClient(
                    timeout=self.guardrail.http_timeout_seconds,
                    follow_redirects=True,
                    max_redirects=2,
                    verify=False,
                ) as client:
                    await _fetch_all(client)

        return apis, fetched_bundles
