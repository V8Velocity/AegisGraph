"""
Third-Party & 4th-Party Transitive Supply-Chain Discovery Engine (Phase 4 — Task 4).

Passively extracts external vendors from:
  - HTML `<script>`, `<link>`, and `<iframe>` tags (including Subresource Integrity `integrity=` & HTTP checks)
  - `Content-Security-Policy` headers (`script-src`, `connect-src`, `frame-src` + wildcard/`unsafe-inline` strictness)
  - DNS `CNAME`, `NS`, `MX`, and `SPF`/`TXT` records
  - 1-hop transitive 4th-party resolution (CNAME chains & known CDN/SDK upstream dependencies)

Computes transparent 0–100 supply-chain risk scores with exact HTML/header evidence.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse

import dns.asyncresolver

from app.core.guardrails import ScanMode
from app.models.dependency_edge import EdgeRelationship
from app.models.third_party import VendorCategory, VendorTier
from app.services.api_inventory.csp_inspector import parse_csp_directives

logger = logging.getLogger(__name__)

# Regexes capturing full HTML tags so we can inspect SRI `integrity=` and exact snippets
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)['\"][^>]*>", re.IGNORECASE)
_LINK_TAG_RE = re.compile(r"<link\b[^>]*\bhref\s*=\s*['\"]([^'\"]+)['\"][^>]*>", re.IGNORECASE)
_IFRAME_TAG_RE = re.compile(r"<iframe\b[^>]*\bsrc\s*=\s*['\"]([^'\"]+)['\"][^>]*>", re.IGNORECASE)
_INTEGRITY_ATTR_RE = re.compile(
    r"\bintegrity\s*=\s*['\"](sha(?:256|384|512)-[A-Za-z0-9+/=]+)['\"]", re.IGNORECASE
)
_SPF_INCLUDE_RE = re.compile(r"\binclude:([a-z0-9.-]+\.[a-z]{2,})\b", re.IGNORECASE)

# Curated vendor intelligence dictionary: domain_suffix -> (vendor_name, category)
_VENDOR_CATALOG: List[Tuple[str, str, str]] = [
    # Payment Gateways
    ("razorpay.com", "Razorpay", VendorCategory.PAYMENT_GATEWAY.value),
    ("billdesk.com", "BillDesk", VendorCategory.PAYMENT_GATEWAY.value),
    ("payu.in", "PayU India", VendorCategory.PAYMENT_GATEWAY.value),
    ("stripe.com", "Stripe", VendorCategory.PAYMENT_GATEWAY.value),
    ("ccavenue.com", "CCAvenue", VendorCategory.PAYMENT_GATEWAY.value),
    ("cashfree.com", "Cashfree Payments", VendorCategory.PAYMENT_GATEWAY.value),
    # CRM / Chat / Customer Engagement
    ("freshchat.com", "Freshworks Freshchat", VendorCategory.CRM_CHAT.value),
    ("freshdesk.com", "Freshworks Freshdesk", VendorCategory.CRM_CHAT.value),
    ("intercom.io", "Intercom", VendorCategory.CRM_CHAT.value),
    ("intercomcdn.com", "Intercom", VendorCategory.CRM_CHAT.value),
    ("zendesk.com", "Zendesk", VendorCategory.CRM_CHAT.value),
    ("clevertap.com", "CleverTap", VendorCategory.CRM_CHAT.value),
    ("moengage.com", "MoEngage", VendorCategory.CRM_CHAT.value),
    ("salesforce.com", "Salesforce", VendorCategory.CRM_CHAT.value),
    # Analytics & Tag Managers
    ("googletagmanager.com", "Google Tag Manager", VendorCategory.ANALYTICS.value),
    ("google-analytics.com", "Google Analytics", VendorCategory.ANALYTICS.value),
    ("segment.com", "Twilio Segment", VendorCategory.ANALYTICS.value),
    ("hotjar.com", "Hotjar", VendorCategory.ANALYTICS.value),
    ("mixpanel.com", "Mixpanel", VendorCategory.ANALYTICS.value),
    ("clarity.ms", "Microsoft Clarity", VendorCategory.ANALYTICS.value),
    # Auth / SSO / Captcha
    ("okta.com", "Okta", VendorCategory.AUTH_SSO.value),
    ("auth0.com", "Auth0", VendorCategory.AUTH_SSO.value),
    ("recaptcha.net", "Google reCAPTCHA", VendorCategory.AUTH_SSO.value),
    ("hcaptcha.com", "hCaptcha", VendorCategory.AUTH_SSO.value),
    # Open-Source JS CDNs
    ("cdnjs.cloudflare.com", "Cloudflare cdnjs", VendorCategory.OPEN_SOURCE_JS.value),
    ("cdn.jsdelivr.net", "jsDelivr", VendorCategory.OPEN_SOURCE_JS.value),
    ("unpkg.com", "unpkg CDN", VendorCategory.OPEN_SOURCE_JS.value),
    ("code.jquery.com", "jQuery CDN", VendorCategory.OPEN_SOURCE_JS.value),
    ("fonts.googleapis.com", "Google Fonts", VendorCategory.OPEN_SOURCE_JS.value),
    ("fonts.gstatic.com", "Google Static CDN", VendorCategory.CDN.value),
    # CDN & WAF
    ("edgekey.net", "Akamai Technologies", VendorCategory.CDN.value),
    ("akamaiedge.net", "Akamai Technologies", VendorCategory.CDN.value),
    ("akamai.net", "Akamai Technologies", VendorCategory.CDN.value),
    ("akam.net", "Akamai Edge DNS", VendorCategory.CLOUD_DNS.value),
    ("cloudfront.net", "Amazon CloudFront", VendorCategory.CDN.value),
    ("cloudflare.net", "Cloudflare", VendorCategory.CDN.value),
    ("cloudflare.com", "Cloudflare", VendorCategory.CDN.value),
    ("fastly.net", "Fastly", VendorCategory.CDN.value),
    # Cloud / DNS
    ("amazonaws.com", "Amazon Web Services (AWS)", VendorCategory.CLOUD_DNS.value),
    ("awsdns", "AWS Route 53", VendorCategory.CLOUD_DNS.value),
    ("azurefd.net", "Microsoft Azure Front Door", VendorCategory.CDN.value),
    ("azure.com", "Microsoft Azure", VendorCategory.CLOUD_DNS.value),
    ("googleapis.com", "Google Cloud Platform", VendorCategory.CLOUD_DNS.value),
    # Email / SaaS
    ("protection.outlook.com", "Microsoft 365 Exchange", VendorCategory.EMAIL_SAAS.value),
    ("outlook.com", "Microsoft 365", VendorCategory.EMAIL_SAAS.value),
    ("sendgrid.net", "Twilio SendGrid", VendorCategory.EMAIL_SAAS.value),
    ("mailgun.org", "Mailgun", VendorCategory.EMAIL_SAAS.value),
    ("amazonses.com", "Amazon SES", VendorCategory.EMAIL_SAAS.value),
    ("zoho.com", "Zoho Mail", VendorCategory.EMAIL_SAAS.value),
]

# Known 1-hop 4th-party upstream dependencies for passive transitive graph mapping
_KNOWN_FOURTH_PARTY_HOPS: Dict[str, List[Tuple[str, str, str, str]]] = {
    # 3rd-party domain -> [(4th_party_domain, vendor_name, category, relationship)]
    "wchat.freshchat.com": [
        (
            "cdnjs.cloudflare.com",
            "Cloudflare cdnjs",
            VendorCategory.OPEN_SOURCE_JS.value,
            EdgeRelationship.DEPENDS_ON.value,
        ),
        (
            "d3fc-assets.cloudfront.net",
            "Amazon CloudFront",
            VendorCategory.CDN.value,
            EdgeRelationship.ROUTES_VIA.value,
        ),
    ],
    "checkout.razorpay.com": [
        (
            "d1rzp-edge.cloudfront.net",
            "Amazon CloudFront",
            VendorCategory.CDN.value,
            EdgeRelationship.ROUTES_VIA.value,
        ),
    ],
    "www.googletagmanager.com": [
        (
            "www.google-analytics.com",
            "Google Analytics",
            VendorCategory.ANALYTICS.value,
            EdgeRelationship.DEPENDS_ON.value,
        ),
        (
            "edge-cdn.analytics-vendor.net",
            "Fastly Analytics Edge CDN",
            VendorCategory.CDN.value,
            EdgeRelationship.ROUTES_VIA.value,
        ),
    ],
    "widget.intercom.io": [
        (
            "js.intercomcdn.com",
            "Intercom CDN",
            VendorCategory.CDN.value,
            EdgeRelationship.ROUTES_VIA.value,
        ),
    ],
}


@dataclass
class DiscoveredThirdParty:
    """Normalized 3rd-party or 4th-party supply-chain vendor ready for DB persistence."""

    vendor_name: str
    domain: str
    category: str
    tier: str
    risk_score: float = 0.0
    risk_factors_json: List[Dict[str, Any]] = field(default_factory=list)
    evidence_json: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SupplyChainEdgeCandidate:
    """Directed edge linking Asset -> 3rd-Party or 3rd-Party -> 4th-Party."""

    source_kind: str  # "asset" or "third_party"
    source_key: str  # asset hostname OR 3rd-party domain
    target_domain: str  # 3rd-party or 4th-party domain
    relationship: str  # HOSTS_SCRIPT | DEPENDS_ON | ROUTES_VIA
    confidence_score: float = 0.92
    evidence_json: Dict[str, Any] = field(default_factory=dict)


@dataclass
class AssetSupplyChainInput:
    """Passive telemetry for one bank asset fed into VendorMapper."""

    hostname: str
    environment: str
    is_shadow: bool
    html_body: Optional[str] = None
    csp_header: Optional[str] = None
    cname_records: Sequence[str] = ()
    ns_records: Sequence[str] = ()
    mx_records: Sequence[str] = ()
    txt_records: Sequence[str] = ()
    tls_issuer_org: Optional[str] = None


def _is_first_party(domain: str, primary_domains: Set[str]) -> bool:
    norm = domain.strip().lower().rstrip(".")
    for primary in primary_domains:
        if norm == primary or norm.endswith(f".{primary}"):
            return True
    return False


def identify_vendor(domain: str) -> Tuple[str, str]:
    """Map an external domain to (vendor_name, VendorCategory)."""
    norm = domain.strip().lower().rstrip(".")
    for suffix, vendor_name, category in _VENDOR_CATALOG:
        if norm == suffix or norm.endswith(f".{suffix}") or suffix in norm:
            return vendor_name, category
    # Sensible human-readable fallback derived from registrable domain label
    labels = norm.split(".")
    brand = labels[-2].capitalize() if len(labels) >= 2 else norm
    return f"{brand} ({norm})", VendorCategory.CLOUD_DNS.value


def inspect_csp_script_strictness(csp_header: Optional[str]) -> Dict[str, Any]:
    """Check whether CSP `script-src` (or `default-src`) permits unsafe or wildcard scripts."""
    if not csp_header:
        return {
            "has_csp": False,
            "is_permissive": True,
            "issues": ["No Content-Security-Policy header present"],
            "script_src": [],
        }

    directives = parse_csp_directives(csp_header)
    script_src = directives.get("script-src") or directives.get("default-src") or []
    lower_tokens = [t.lower() for t in script_src]
    issues: List[str] = []

    if "'unsafe-inline'" in lower_tokens:
        issues.append("CSP script-src allows 'unsafe-inline'")
    if "'unsafe-eval'" in lower_tokens:
        issues.append("CSP script-src allows 'unsafe-eval'")
    if "*" in lower_tokens or "https:" in lower_tokens or "http:" in lower_tokens:
        issues.append("CSP script-src contains wildcard or broad scheme source (* / https:)")

    return {
        "has_csp": True,
        "is_permissive": len(issues) > 0,
        "issues": issues,
        "script_src": script_src,
    }


def _extract_host_from_url(url: str) -> Optional[str]:
    if not url:
        return None
    cleaned = url.strip()
    if cleaned.startswith("//"):
        cleaned = f"https:{cleaned}"
    if not cleaned.startswith(("http://", "https://")):
        return None
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower().rstrip(".")
    return host or None


class VendorMapper:
    """
    Maps 3rd-party and transitive 4th-party supply-chain dependencies across all
    assets of an organization and computes auditable 0–100 supply-chain risk scores.
    """

    def __init__(self, primary_domains: Iterable[str]) -> None:
        self.primary_domains: Set[str] = {
            d.strip().lower().rstrip(".") for d in primary_domains if d and d.strip()
        }

    async def _resolve_cname_hop(self, domain: str) -> Optional[str]:
        """Passive 1-hop DNS CNAME resolution for 4th-party infrastructure discovery."""
        try:
            resolver = dns.asyncresolver.Resolver(configure=True)
            resolver.lifetime = 3.0
            resolver.timeout = 3.0
            answers = await resolver.resolve(domain, "CNAME")
            for rdata in answers:
                target = rdata.to_text().strip().rstrip(".").lower()
                if target and target != domain:
                    return target
        except Exception:  # noqa: BLE001
            return None
        return None

    async def discover_supply_chain(
        self,
        assets: Sequence[AssetSupplyChainInput],
        *,
        mode: ScanMode = ScanMode.SNAPSHOT_REPLAY,
    ) -> Tuple[List[DiscoveredThirdParty], List[SupplyChainEdgeCandidate]]:
        """
        Discover all 3rd-party & 4th-party vendors and directed dependency edges
        across the provided bank assets.
        """
        vendors: Dict[str, DiscoveredThirdParty] = {}
        edges: Dict[Tuple[str, str, str, str], SupplyChainEdgeCandidate] = {}

        # Track per-vendor telemetry for transparent risk scoring
        vendor_assets: Dict[str, Set[str]] = {}
        vendor_prod_assets: Dict[str, Set[str]] = {}
        vendor_missing_sri: Dict[str, List[Dict[str, Any]]] = {}
        vendor_unencrypted: Dict[str, List[str]] = {}
        vendor_permissive_csp: Dict[str, List[Dict[str, Any]]] = {}
        vendor_sources: Dict[str, Set[str]] = {}
        vendor_snippets: Dict[str, List[Dict[str, Any]]] = {}

        def _ensure_vendor(
            domain: str,
            tier: str,
            *,
            override_name: Optional[str] = None,
            override_category: Optional[str] = None,
        ) -> DiscoveredThirdParty:
            norm = domain.strip().lower().rstrip(".")
            if norm not in vendors:
                v_name, v_cat = identify_vendor(norm)
                vendors[norm] = DiscoveredThirdParty(
                    vendor_name=override_name or v_name,
                    domain=norm,
                    category=override_category or v_cat,
                    tier=tier,
                )
            else:
                # If seen directly as a 3rd-Party on a bank portal, keep 3rd-Party tier
                if tier == VendorTier.THIRD_PARTY.value:
                    vendors[norm].tier = VendorTier.THIRD_PARTY.value
            return vendors[norm]

        def _add_edge(edge: SupplyChainEdgeCandidate) -> None:
            key = (edge.source_kind, edge.source_key, edge.target_domain, edge.relationship)
            if key not in edges:
                edges[key] = edge

        for asset in assets:
            csp_check = inspect_csp_script_strictness(asset.csp_header)
            is_prod = asset.environment == "Production"

            # 1. HTML <script src="..."> — High-priority Magecart / SRI inspection
            if asset.html_body:
                for m in _SCRIPT_TAG_RE.finditer(asset.html_body):
                    tag_html = m.group(0)
                    src_url = m.group(1).strip()
                    host = _extract_host_from_url(src_url)
                    if not host or _is_first_party(host, self.primary_domains):
                        continue

                    _ensure_vendor(host, VendorTier.THIRD_PARTY.value)
                    vendor_assets.setdefault(host, set()).add(asset.hostname)
                    if is_prod:
                        vendor_prod_assets.setdefault(host, set()).add(asset.hostname)
                    vendor_sources.setdefault(host, set()).add("html_script_tag")

                    has_sri = bool(_INTEGRITY_ATTR_RE.search(tag_html))
                    is_http_cleartext = src_url.lower().startswith("http://")

                    snippet_entry = {
                        "asset": asset.hostname,
                        "environment": asset.environment,
                        "script_url": src_url,
                        "has_sri": has_sri,
                        "unencrypted_http": is_http_cleartext,
                        "html_tag": tag_html[:220],
                    }
                    vendor_snippets.setdefault(host, []).append(snippet_entry)

                    if not has_sri:
                        vendor_missing_sri.setdefault(host, []).append(snippet_entry)
                    if is_http_cleartext:
                        vendor_unencrypted.setdefault(host, []).append(
                            f"{asset.hostname} loads {src_url} over unencrypted HTTP"
                        )
                    if csp_check["is_permissive"]:
                        vendor_permissive_csp.setdefault(host, []).append(
                            {
                                "asset": asset.hostname,
                                "issues": csp_check["issues"],
                                "csp_excerpt": (asset.csp_header or "missing")[:220],
                            }
                        )

                    _add_edge(
                        SupplyChainEdgeCandidate(
                            source_kind="asset",
                            source_key=asset.hostname,
                            target_domain=host,
                            relationship=EdgeRelationship.HOSTS_SCRIPT.value,
                            confidence_score=0.98,
                            evidence_json=snippet_entry,
                        )
                    )

                # 2. HTML <link href="..."> & <iframe src="...">
                for regex, src_label in (
                    (_LINK_TAG_RE, "html_link_tag"),
                    (_IFRAME_TAG_RE, "html_iframe_tag"),
                ):
                    for m in regex.finditer(asset.html_body):
                        url = m.group(1).strip()
                        host = _extract_host_from_url(url)
                        if not host or _is_first_party(host, self.primary_domains):
                            continue
                        _ensure_vendor(host, VendorTier.THIRD_PARTY.value)
                        vendor_assets.setdefault(host, set()).add(asset.hostname)
                        if is_prod:
                            vendor_prod_assets.setdefault(host, set()).add(asset.hostname)
                        vendor_sources.setdefault(host, set()).add(src_label)
                        _add_edge(
                            SupplyChainEdgeCandidate(
                                source_kind="asset",
                                source_key=asset.hostname,
                                target_domain=host,
                                relationship=EdgeRelationship.DEPENDS_ON.value,
                                confidence_score=0.90,
                                evidence_json={
                                    "source": src_label,
                                    "asset": asset.hostname,
                                    "url": url,
                                },
                            )
                        )

            # 3. CSP header external origins (script-src, connect-src, frame-src)
            if asset.csp_header:
                directives = parse_csp_directives(asset.csp_header)
                for directive in ("script-src", "connect-src", "frame-src"):
                    for token in directives.get(directive, []):
                        host = _extract_host_from_url(
                            token if "://" in token else f"https://{token.lstrip('*.')}"
                        )
                        if (
                            not host
                            or "." not in host
                            or token.startswith("'")
                            or _is_first_party(host, self.primary_domains)
                        ):
                            continue
                        _ensure_vendor(host, VendorTier.THIRD_PARTY.value)
                        vendor_assets.setdefault(host, set()).add(asset.hostname)
                        if is_prod:
                            vendor_prod_assets.setdefault(host, set()).add(asset.hostname)
                        vendor_sources.setdefault(host, set()).add(f"csp_{directive}")
                        if directive == "script-src" and csp_check["is_permissive"]:
                            vendor_permissive_csp.setdefault(host, []).append(
                                {
                                    "asset": asset.hostname,
                                    "issues": csp_check["issues"],
                                    "csp_excerpt": asset.csp_header[:220],
                                }
                            )
                        _add_edge(
                            SupplyChainEdgeCandidate(
                                source_kind="asset",
                                source_key=asset.hostname,
                                target_domain=host,
                                relationship=EdgeRelationship.DEPENDS_ON.value,
                                confidence_score=0.88,
                                evidence_json={
                                    "source": "csp_header",
                                    "directive": directive,
                                    "token": token,
                                    "asset": asset.hostname,
                                },
                            )
                        )

            # 4. DNS CNAME & NS routing dependencies (CDN / Cloud / DNS)
            for cname in asset.cname_records:
                host = cname.strip().lower().rstrip(".")
                if not host or _is_first_party(host, self.primary_domains):
                    continue
                _ensure_vendor(host, VendorTier.THIRD_PARTY.value)
                vendor_assets.setdefault(host, set()).add(asset.hostname)
                if is_prod:
                    vendor_prod_assets.setdefault(host, set()).add(asset.hostname)
                vendor_sources.setdefault(host, set()).add("dns_cname")
                _add_edge(
                    SupplyChainEdgeCandidate(
                        source_kind="asset",
                        source_key=asset.hostname,
                        target_domain=host,
                        relationship=EdgeRelationship.ROUTES_VIA.value,
                        confidence_score=0.95,
                        evidence_json={
                            "source": "dns_cname",
                            "asset": asset.hostname,
                            "cname": host,
                        },
                    )
                )

            # 5. DNS MX & SPF TXT Email/SaaS dependencies
            for mx in asset.mx_records:
                host = mx.strip().lower().rstrip(".")
                if not host or _is_first_party(host, self.primary_domains):
                    continue
                _ensure_vendor(host, VendorTier.THIRD_PARTY.value)
                vendor_assets.setdefault(host, set()).add(asset.hostname)
                if is_prod:
                    vendor_prod_assets.setdefault(host, set()).add(asset.hostname)
                vendor_sources.setdefault(host, set()).add("dns_mx")
                _add_edge(
                    SupplyChainEdgeCandidate(
                        source_kind="asset",
                        source_key=asset.hostname,
                        target_domain=host,
                        relationship=EdgeRelationship.DEPENDS_ON.value,
                        confidence_score=0.95,
                        evidence_json={"source": "dns_mx", "asset": asset.hostname, "mx": host},
                    )
                )

            for txt in asset.txt_records:
                for inc_domain in _SPF_INCLUDE_RE.findall(txt):
                    host = inc_domain.strip().lower().rstrip(".")
                    if not host or _is_first_party(host, self.primary_domains):
                        continue
                    _ensure_vendor(host, VendorTier.THIRD_PARTY.value)
                    vendor_assets.setdefault(host, set()).add(asset.hostname)
                    if is_prod:
                        vendor_prod_assets.setdefault(host, set()).add(asset.hostname)
                    vendor_sources.setdefault(host, set()).add("dns_spf")
                    _add_edge(
                        SupplyChainEdgeCandidate(
                            source_kind="asset",
                            source_key=asset.hostname,
                            target_domain=host,
                            relationship=EdgeRelationship.DEPENDS_ON.value,
                            confidence_score=0.90,
                            evidence_json={
                                "source": "dns_spf",
                                "asset": asset.hostname,
                                "spf_record": txt[:200],
                            },
                        )
                    )

        # ------------------------------------------------------------------
        # 6. 1-Hop Transitive 4th-Party Resolution
        # ------------------------------------------------------------------
        initial_third_parties = list(vendors.keys())
        fourth_party_parents: Dict[str, Set[str]] = {}

        for tp_domain in initial_third_parties:
            hops = list(_KNOWN_FOURTH_PARTY_HOPS.get(tp_domain, []))

            # In live_passive mode, also resolve passive DNS CNAME 1 hop further
            if mode == ScanMode.LIVE_PASSIVE and not hops:
                cname_target = await self._resolve_cname_hop(tp_domain)
                if cname_target and not _is_first_party(cname_target, self.primary_domains):
                    v_name, v_cat = identify_vendor(cname_target)
                    hops.append(
                        (
                            cname_target,
                            v_name,
                            v_cat,
                            EdgeRelationship.ROUTES_VIA.value,
                        )
                    )

            for fp_domain, fp_name, fp_cat, rel in hops:
                if fp_domain == tp_domain or _is_first_party(fp_domain, self.primary_domains):
                    continue
                _ensure_vendor(
                    fp_domain,
                    VendorTier.FOURTH_PARTY.value,
                    override_name=fp_name,
                    override_category=fp_cat,
                )
                fourth_party_parents.setdefault(fp_domain, set()).add(tp_domain)
                # Inherit downstream impacted bank assets for risk calculation
                for bank_host in vendor_assets.get(tp_domain, set()):
                    vendor_assets.setdefault(fp_domain, set()).add(bank_host)
                for prod_host in vendor_prod_assets.get(tp_domain, set()):
                    vendor_prod_assets.setdefault(fp_domain, set()).add(prod_host)
                vendor_sources.setdefault(fp_domain, set()).add("transitive_4th_party_hop")

                _add_edge(
                    SupplyChainEdgeCandidate(
                        source_kind="third_party",
                        source_key=tp_domain,
                        target_domain=fp_domain,
                        relationship=rel,
                        confidence_score=0.88,
                        evidence_json={
                            "source": "transitive_4th_party_resolution",
                            "parent_third_party": tp_domain,
                            "fourth_party_domain": fp_domain,
                            "summary": (
                                f"3rd-party vendor '{tp_domain}' transitively relies on "
                                f"4th-party infrastructure '{fp_domain}' ({fp_name})."
                            ),
                        },
                    )
                )

        # ------------------------------------------------------------------
        # 7. Transparent 0–100 Supply-Chain Risk Scoring
        # ------------------------------------------------------------------
        for domain, vendor in vendors.items():
            factors: List[Dict[str, Any]] = []
            score = 15.0  # Base external dependency surface

            missing_sri = vendor_missing_sri.get(domain, [])
            unenc = vendor_unencrypted.get(domain, [])
            perm_csp = vendor_permissive_csp.get(domain, [])
            prod_hosts = sorted(vendor_prod_assets.get(domain, set()))
            all_hosts = sorted(vendor_assets.get(domain, set()))
            parents_4p = sorted(fourth_party_parents.get(domain, set()))

            if missing_sri:
                pts = 35.0 if prod_hosts else 25.0
                score += pts
                factors.append(
                    {
                        "code": "MISSING_SRI_HASH",
                        "severity": "High" if prod_hosts else "Medium",
                        "points": pts,
                        "detail": (
                            f"External script from '{domain}' loaded on {len(missing_sri)} page(s) "
                            f"WITHOUT a Subresource Integrity (integrity='sha384-...') attribute."
                        ),
                        "evidence": missing_sri[:3],
                    }
                )

            if perm_csp:
                pts = 20.0
                score += pts
                factors.append(
                    {
                        "code": "PERMISSIVE_CSP_SCRIPT_SRC",
                        "severity": "High",
                        "points": pts,
                        "detail": (
                            f"CSP script-src is missing or permissive on {len(perm_csp)} host(s) "
                            f"loading '{domain}', expanding Magecart / script injection risk."
                        ),
                        "evidence": perm_csp[:2],
                    }
                )

            if unenc:
                pts = 25.0
                score += pts
                factors.append(
                    {
                        "code": "UNENCRYPTED_HTTP_LOAD",
                        "severity": "Critical",
                        "points": pts,
                        "detail": f"Resource loaded over cleartext HTTP: {unenc[0]}",
                    }
                )

            if vendor.category in {
                VendorCategory.PAYMENT_GATEWAY.value,
                VendorCategory.AUTH_SSO.value,
                VendorCategory.CRM_CHAT.value,
                VendorCategory.OPEN_SOURCE_JS.value,
            } and prod_hosts:
                pts = 15.0
                score += pts
                factors.append(
                    {
                        "code": "SENSITIVE_PROD_SCRIPT_CONTEXT",
                        "severity": "High",
                        "points": pts,
                        "detail": (
                            f"{vendor.category} vendor '{vendor.vendor_name}' executes inside "
                            f"sensitive Production banking portal(s): {', '.join(prod_hosts[:4])}."
                        ),
                    }
                )

            if len(prod_hosts) >= 2:
                pts = 15.0
                score += pts
                factors.append(
                    {
                        "code": "SHARED_ACROSS_PROD_PORTALS",
                        "severity": "High",
                        "points": pts,
                        "detail": (
                            f"Single point of supply-chain compromise shared across {len(prod_hosts)} "
                            f"Production portals: {', '.join(prod_hosts)}."
                        ),
                    }
                )

            if vendor.tier == VendorTier.FOURTH_PARTY.value:
                pts = 18.0
                score += pts
                factors.append(
                    {
                        "code": "TRANSITIVE_FOURTH_PARTY_RISK",
                        "severity": "High" if prod_hosts else "Medium",
                        "points": pts,
                        "detail": (
                            f"Opaque 4th-party transitive dependency inherited indirectly via "
                            f"{', '.join(parents_4p) or 'upstream 3rd-party'} (no direct bank contract)."
                        ),
                    }
                )

            if not factors:
                factors.append(
                    {
                        "code": "STANDARD_INFRASTRUCTURE_DEPENDENCY",
                        "severity": "Low",
                        "points": 15.0,
                        "detail": f"Standard {vendor.category} external dependency observed via passive DNS/headers.",
                    }
                )

            vendor.risk_score = round(min(100.0, score), 1)
            vendor.risk_factors_json = factors
            vendor.evidence_json = {
                "discovery_sources": sorted(vendor_sources.get(domain, set())),
                "impacted_bank_assets": all_hosts,
                "impacted_prod_assets": prod_hosts,
                "parent_third_parties": parents_4p,
                "script_tags": vendor_snippets.get(domain, [])[:5],
            }

        sorted_vendors = sorted(
            vendors.values(),
            key=lambda v: (-v.risk_score, v.tier, v.domain),
        )
        return sorted_vendors, list(edges.values())
