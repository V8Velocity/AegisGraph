"""
Passive Technology & Version Fingerprinting Engine (Phase 3).

Detects Web Servers, Frameworks, CMS, Languages, OS hints, and Cloud/CDN layers
purely from passively collected HTTP headers (`Server`, `X-Powered-By`, cookies),
HTML `<meta name="generator">`, DOM markers, `<script src>` paths, and DNS/CDN cues.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from app.models.technology import TechCategory
from app.services.tech_cve.cpe_normalizer import extract_os_backport_hint, normalize_to_cpe
from app.services.tech_cve.types import DetectedTechnology

_META_GENERATOR_RE = re.compile(
    r"""<meta\b[^>]*?\bname\s*=\s*["']generator["'][^>]*?\bcontent\s*=\s*["']([^"']+)["']""",
    re.IGNORECASE,
)

# Passive script filename / HTML DOM library signatures
_SCRIPT_TECH_PATTERNS: List[Tuple[re.Pattern[str], str, str, float]] = [
    (
        re.compile(r"jquery[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.IGNORECASE),
        TechCategory.FRAMEWORK.value,
        "jQuery",
        0.94,
    ),
    (
        re.compile(r"bootstrap[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.(?:js|css)", re.IGNORECASE),
        TechCategory.FRAMEWORK.value,
        "Bootstrap",
        0.90,
    ),
    (
        re.compile(r"angular[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.IGNORECASE),
        TechCategory.FRAMEWORK.value,
        "Angular",
        0.90,
    ),
    (
        re.compile(r"react(?:\.production)?[-.](\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js", re.IGNORECASE),
        TechCategory.FRAMEWORK.value,
        "React",
        0.90,
    ),
    (
        re.compile(r"wp-content/|wp-includes/", re.IGNORECASE),
        TechCategory.CMS.value,
        "WordPress",
        0.88,
    ),
    (
        re.compile(r"__NEXT_DATA__|/_next/static/", re.IGNORECASE),
        TechCategory.FRAMEWORK.value,
        "Next.js",
        0.90,
    ),
]

# Server banner product normalization: regex -> (category, display_name)
_SERVER_HEADER_PATTERNS: List[Tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"nginx(?:/([^\s]+))?", re.IGNORECASE), TechCategory.WEB_SERVER.value, "nginx"),
    (re.compile(r"apache(?:/([^\s]+))?", re.IGNORECASE), TechCategory.WEB_SERVER.value, "Apache HTTP Server"),
    (re.compile(r"microsoft-iis(?:/([^\s]+))?", re.IGNORECASE), TechCategory.WEB_SERVER.value, "Microsoft-IIS"),
    (re.compile(r"tomcat(?:/([^\s]+))?", re.IGNORECASE), TechCategory.WEB_SERVER.value, "Apache Tomcat"),
    (re.compile(r"akamaighost", re.IGNORECASE), TechCategory.CLOUD_CDN.value, "Akamai"),
    (re.compile(r"cloudflare", re.IGNORECASE), TechCategory.CLOUD_CDN.value, "Cloudflare"),
    (re.compile(r"cloudfront", re.IGNORECASE), TechCategory.CLOUD_CDN.value, "AWS CloudFront"),
    (re.compile(r"amazons3", re.IGNORECASE), TechCategory.CLOUD_CDN.value, "Amazon S3"),
]

_POWERED_BY_PATTERNS: List[Tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"php(?:/([^\s;]+))?", re.IGNORECASE), TechCategory.LANGUAGE.value, "PHP"),
    (re.compile(r"express", re.IGNORECASE), TechCategory.FRAMEWORK.value, "Express"),
    (re.compile(r"asp\.net", re.IGNORECASE), TechCategory.FRAMEWORK.value, "ASP.NET"),
    (re.compile(r"next\.js(?:\s+([^\s]+))?", re.IGNORECASE), TechCategory.FRAMEWORK.value, "Next.js"),
]

_COOKIE_SIGNATURES: List[Tuple[str, str, str, float]] = [
    ("phpsessid", TechCategory.LANGUAGE.value, "PHP", 0.85),
    ("jsessionid", TechCategory.LANGUAGE.value, "Java", 0.82),
    ("asp.net_sessionid", TechCategory.FRAMEWORK.value, "ASP.NET", 0.85),
    ("connect.sid", TechCategory.FRAMEWORK.value, "Express", 0.80),
]


def detect_version_change(
    previous_version: Optional[str],
    new_version: Optional[str],
) -> bool:
    """Return True only when a meaningful version transition occurred across scans."""
    prev = (previous_version or "").strip()
    curr = (new_version or "").strip()
    if not prev or not curr:
        return False
    return prev != curr


def fingerprint_technologies(
    *,
    server_header: Optional[str] = None,
    x_powered_by: Optional[str] = None,
    response_headers: Optional[Dict[str, str]] = None,
    html_body: Optional[str] = None,
    script_urls: Sequence[str] = (),
    cdn_waf: Optional[str] = None,
    cloud_provider: Optional[str] = None,
) -> List[DetectedTechnology]:
    """
    Passively extract normalized technologies, versions, CPE 2.3 identifiers,
    and exact audit evidence for a single external asset.
    """
    headers_lower = {k.lower(): str(v) for k, v in (response_headers or {}).items()}
    srv = server_header or headers_lower.get("server")
    powered = x_powered_by or headers_lower.get("x-powered-by")

    found: Dict[Tuple[str, str], DetectedTechnology] = {}

    def _register(
        *,
        category: str,
        product_name: str,
        raw_version: Optional[str],
        confidence: float,
        evidence: Dict[str, Any],
        full_banner_hint: Optional[str] = None,
    ) -> None:
        key = (category, product_name)
        cpe = normalize_to_cpe(
            product_name,
            raw_version=full_banner_hint or raw_version,
        )
        # Preserve OS distro suffix (e.g. "1.18.0 (Ubuntu)") in raw_version if banner carried it
        display_version = raw_version
        if full_banner_hint and cpe.os_backport_distro and display_version:
            if cpe.os_backport_distro.lower() not in display_version.lower():
                display_version = f"{display_version} ({cpe.os_backport_distro})"

        existing = found.get(key)
        if existing is None:
            found[key] = DetectedTechnology(
                category=category,
                product_name=product_name,
                raw_version=display_version,
                normalized_cpe=cpe.cpe_uri,
                confidence_score=round(confidence, 4),
                evidence_json=evidence,
                os_backport_distro=cpe.os_backport_distro,
            )
        else:
            # Upgrade version/confidence if new signal is more specific
            if not existing.raw_version and display_version:
                existing.raw_version = display_version
                existing.normalized_cpe = cpe.cpe_uri
                existing.os_backport_distro = cpe.os_backport_distro
            existing.confidence_score = round(max(existing.confidence_score, confidence), 4)
            sources = list(existing.evidence_json.get("additional_signals") or [])
            sources.append(evidence)
            existing.evidence_json["additional_signals"] = sources

    # 1. Server HTTP Header
    if srv:
        for pattern, category, product_name in _SERVER_HEADER_PATTERNS:
            m = pattern.search(srv)
            if m:
                ver = m.group(1) if m.lastindex and m.group(1) else None
                _register(
                    category=category,
                    product_name=product_name,
                    raw_version=ver,
                    confidence=0.95 if ver else 0.88,
                    evidence={"source": "http_header", "header": "Server", "raw_value": srv},
                    full_banner_hint=srv,
                )
        # Also extract explicit OS hints like "(Ubuntu)" or "(Debian)" from Server banner
        os_hint = extract_os_backport_hint(srv)
        if os_hint:
            _register(
                category=TechCategory.OS.value,
                product_name=os_hint,
                raw_version=None,
                confidence=0.82,
                evidence={"source": "http_header_os_hint", "header": "Server", "raw_value": srv},
            )

    # 2. X-Powered-By HTTP Header
    if powered:
        for pattern, category, product_name in _POWERED_BY_PATTERNS:
            m = pattern.search(powered)
            if m:
                ver = m.group(1) if m.lastindex and m.group(1) else None
                _register(
                    category=category,
                    product_name=product_name,
                    raw_version=ver,
                    confidence=0.95 if ver else 0.90,
                    evidence={
                        "source": "http_header",
                        "header": "X-Powered-By",
                        "raw_value": powered,
                    },
                    full_banner_hint=powered,
                )

    # 3. Set-Cookie hints
    set_cookie = headers_lower.get("set-cookie", "").lower()
    if set_cookie:
        for cookie_token, category, product_name, conf in _COOKIE_SIGNATURES:
            if cookie_token in set_cookie:
                _register(
                    category=category,
                    product_name=product_name,
                    raw_version=None,
                    confidence=conf,
                    evidence={
                        "source": "http_cookie",
                        "header": "Set-Cookie",
                        "matched_cookie": cookie_token,
                    },
                )

    # 4. HTML <meta name="generator"> tags
    if html_body:
        for gen_val in _META_GENERATOR_RE.findall(html_body[:65536]):
            clean_gen = gen_val.strip()
            parts = clean_gen.split()
            prod = parts[0]
            ver = parts[1] if len(parts) > 1 else None
            cat = (
                TechCategory.CMS.value
                if prod.lower() in {"wordpress", "drupal", "joomla"}
                else TechCategory.FRAMEWORK.value
            )
            _register(
                category=cat,
                product_name=prod,
                raw_version=ver,
                confidence=0.92,
                evidence={
                    "source": "html_meta_generator",
                    "raw_value": clean_gen,
                },
            )

    # 5. HTML DOM markers & <script src> paths
    combined_dom_scripts = f"{html_body or ''}\n" + "\n".join(script_urls)
    if combined_dom_scripts.strip():
        for pattern, category, product_name, conf in _SCRIPT_TECH_PATTERNS:
            m = pattern.search(combined_dom_scripts)
            if m:
                ver = m.group(1) if m.lastindex and m.group(1) else None
                _register(
                    category=category,
                    product_name=product_name,
                    raw_version=ver,
                    confidence=conf,
                    evidence={
                        "source": "html_dom_or_script",
                        "matched_marker": m.group(0),
                    },
                )

    # 6. Cloud / CDN / WAF layers from passive DNS + HTTP header detection
    if cdn_waf:
        _register(
            category=TechCategory.CLOUD_CDN.value,
            product_name=cdn_waf,
            raw_version=None,
            confidence=0.90,
            evidence={"source": "passive_cdn_waf", "detected_layer": cdn_waf},
        )
    if cloud_provider and cloud_provider != cdn_waf and cloud_provider not in {"On-Prem / Bank DC"}:
        _register(
            category=TechCategory.CLOUD_CDN.value,
            product_name=cloud_provider,
            raw_version=None,
            confidence=0.84,
            evidence={"source": "passive_cloud_inference", "cloud_provider": cloud_provider},
        )

    return list(found.values())
