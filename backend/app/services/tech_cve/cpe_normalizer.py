"""
CPE 2.3 Normalizer with Structured Mapping Table, OS Backport Detection & Fuzzy Fallback.

Converts noisy HTTP/DOM technology banners like:
  - "nginx/1.18.0 (Ubuntu)"      -> cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*  (os_backport_distro="Ubuntu")
  - "Apache/2.4.52 (Ubuntu)"     -> cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*
  - "PHP/7.4.33"                 -> cpe:2.3:a:php:php:7.4.33:*:*:*:*:*:*:*
  - "Express"                    -> cpe:2.3:a:expressjs:express:*:*:*:*:*:*:*:*
"""

from __future__ import annotations

import difflib
import re
from typing import Dict, Optional, Tuple

from app.services.tech_cve.types import NormalizedCPE

# Canonical CPE 2.3 registry: alias_key -> (part, vendor, product)
_CPE_REGISTRY: Dict[str, Tuple[str, str, str]] = {
    # Web Servers
    "nginx": ("a", "f5", "nginx"),
    "apache": ("a", "apache", "http_server"),
    "apache http server": ("a", "apache", "http_server"),
    "httpd": ("a", "apache", "http_server"),
    "microsoft-iis": ("a", "microsoft", "internet_information_services"),
    "iis": ("a", "microsoft", "internet_information_services"),
    "tomcat": ("a", "apache", "tomcat"),
    "apache tomcat": ("a", "apache", "tomcat"),
    "openresty": ("a", "openresty", "openresty"),
    "caddy": ("a", "caddyserver", "caddy"),
    "envoy": ("a", "envoyproxy", "envoy"),
    # Frameworks & JS Libraries
    "express": ("a", "expressjs", "express"),
    "expressjs": ("a", "expressjs", "express"),
    "next.js": ("a", "vercel", "next.js"),
    "nextjs": ("a", "vercel", "next.js"),
    "react": ("a", "facebook", "react"),
    "angular": ("a", "angular", "angular"),
    "jquery": ("a", "jquery", "jquery"),
    "bootstrap": ("a", "getbootstrap", "bootstrap"),
    "spring": ("a", "vmware", "spring_framework"),
    "spring boot": ("a", "vmware", "spring_boot"),
    "django": ("a", "djangoproject", "django"),
    "laravel": ("a", "laravel", "laravel"),
    "asp.net": ("a", "microsoft", "asp.net"),
    # CMS
    "wordpress": ("a", "wordpress", "wordpress"),
    "drupal": ("a", "drupal", "drupal"),
    "joomla": ("a", "joomla", "joomla\\!"),
    # Languages & Runtimes
    "php": ("a", "php", "php"),
    "node.js": ("a", "nodejs", "node.js"),
    "nodejs": ("a", "nodejs", "node.js"),
    "java": ("a", "oracle", "jdk"),
    "python": ("a", "python", "python"),
    "openssl": ("a", "openssl", "openssl"),
    "openssh": ("a", "openbsd", "openssh"),
    # Databases
    "postgresql": ("a", "postgresql", "postgresql"),
    "mysql": ("a", "oracle", "mysql"),
    "redis": ("a", "redis", "redis"),
    "mongodb": ("a", "mongodb", "mongodb"),
    # Cloud / CDN / WAF
    "cloudflare": ("a", "cloudflare", "cloudflare"),
    "akamai": ("a", "akamai", "edge_platform"),
    "akamaighost": ("a", "akamai", "edge_platform"),
    "aws cloudfront": ("a", "amazon", "cloudfront"),
    "cloudfront": ("a", "amazon", "cloudfront"),
    "amazon s3": ("a", "amazon", "simple_storage_service"),
    "amazons3": ("a", "amazon", "simple_storage_service"),
    "f5 big-ip": ("a", "f5", "big-ip_access_policy_manager"),
    # Operating Systems
    "ubuntu": ("o", "canonical", "ubuntu_linux"),
    "debian": ("o", "debian", "debian_linux"),
    "rhel": ("o", "redhat", "enterprise_linux"),
    "red hat": ("o", "redhat", "enterprise_linux"),
    "centos": ("o", "centos", "centos"),
    "amazon linux": ("o", "amazon", "amazon_linux"),
    "windows": ("o", "microsoft", "windows_server"),
}

_VERSION_EXTRACT_RE = re.compile(r"(\d+(?:\.\d+){1,3}(?:[-_a-z0-9]+)?)")
_OS_BACKPORT_DISTROS = (
    ("ubuntu", "Ubuntu"),
    ("debian", "Debian"),
    ("red hat", "RHEL"),
    ("rhel", "RHEL"),
    ("centos", "CentOS"),
    ("almalinux", "AlmaLinux"),
    ("rocky", "Rocky Linux"),
    ("amazon linux", "Amazon Linux"),
    ("amzn", "Amazon Linux"),
    ("el7", "RHEL/CentOS 7"),
    ("el8", "RHEL/CentOS 8"),
    ("el9", "RHEL/CentOS 9"),
)


def extract_os_backport_hint(raw_string: str) -> Optional[str]:
    """Detect Linux distro backport tags such as '(Ubuntu)', '(Debian)', or '.el8'."""
    lower = (raw_string or "").lower()
    for token, label in _OS_BACKPORT_DISTROS:
        if token in lower:
            return label
    return None


def _sanitize_cpe_token(text: str) -> str:
    cleaned = re.sub(r"[^a-z0-9._-]+", "_", text.strip().lower())
    return cleaned.strip("_") or "unknown"


def normalize_to_cpe(
    raw_banner_or_product: str,
    raw_version: Optional[str] = None,
) -> NormalizedCPE:
    """
    Normalize a raw technology banner or (product, version) pair into a canonical
    CPE 2.3 string (`cpe:2.3:<part>:<vendor>:<product>:<version>:*:*:*:*:*:*:*`).

    Examples:
      normalize_to_cpe("nginx/1.18.0 (Ubuntu)")
        -> cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*  (os_backport_distro="Ubuntu")
      normalize_to_cpe("Apache HTTP Server", "2.4.52 (Ubuntu)")
        -> cpe:2.3:a:apache:http_server:2.4.52:*:*:*:*:*:*:*
    """
    combined = f"{raw_banner_or_product} {raw_version or ''}".strip()
    os_hint = extract_os_backport_hint(combined)

    # Split banner like "nginx/1.18.0 (Ubuntu)" into product part and version part
    product_raw = raw_banner_or_product.strip()
    version_source = raw_version or ""
    if "/" in product_raw and not version_source:
        left, right = product_raw.split("/", 1)
        product_raw = left.strip()
        version_source = right.strip()
    elif not version_source:
        # Handle space-separated like "jQuery 3.5.1"
        m_inline = _VERSION_EXTRACT_RE.search(product_raw)
        if m_inline:
            version_source = m_inline.group(1)
            product_raw = product_raw[: m_inline.start()].strip(" /-_()")

    # Strip parenthetical OS tag from product name if still present
    product_raw = re.sub(r"\([^)]*\)", "", product_raw).strip()
    lookup_key = product_raw.lower()

    # Extract clean semver-like version string
    clean_version: Optional[str] = None
    if version_source:
        m_ver = _VERSION_EXTRACT_RE.search(version_source)
        if m_ver:
            clean_version = m_ver.group(1)

    cpe_version = clean_version if clean_version else "*"

    # 1. Exact structured registry lookup
    if lookup_key in _CPE_REGISTRY:
        part, vendor, product = _CPE_REGISTRY[lookup_key]
        return NormalizedCPE(
            product_key=lookup_key,
            vendor=vendor,
            product=product,
            part=part,
            clean_version=clean_version,
            cpe_uri=f"cpe:2.3:{part}:{vendor}:{product}:{cpe_version}:*:*:*:*:*:*:*",
            os_backport_distro=os_hint,
            match_method="exact_map",
        )

    # 2. Fuzzy fallback via difflib against known canonical keys
    close = difflib.get_close_matches(lookup_key, list(_CPE_REGISTRY.keys()), n=1, cutoff=0.78)
    if close:
        matched_key = close[0]
        part, vendor, product = _CPE_REGISTRY[matched_key]
        return NormalizedCPE(
            product_key=matched_key,
            vendor=vendor,
            product=product,
            part=part,
            clean_version=clean_version,
            cpe_uri=f"cpe:2.3:{part}:{vendor}:{product}:{cpe_version}:*:*:*:*:*:*:*",
            os_backport_distro=os_hint,
            match_method="fuzzy_map",
        )

    # 3. Clean sanitized fallback CPE 2.3 string
    safe_token = _sanitize_cpe_token(product_raw)
    return NormalizedCPE(
        product_key=safe_token,
        vendor=safe_token,
        product=safe_token,
        part="a",
        clean_version=clean_version,
        cpe_uri=f"cpe:2.3:a:{safe_token}:{safe_token}:{cpe_version}:*:*:*:*:*:*:*",
        os_backport_distro=os_hint,
        match_method="fallback_sanitized",
    )
