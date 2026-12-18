"""
Explainable Environment Classification Engine (Phase 2).

Classifies every discovered external asset into one of:
  - Production
  - UAT
  - QA
  - Development
  - Testing
  - Sandbox
  - Unknown

Uses an auditable weighted-feature logistic (softmax) hybrid model combining:
  1. Hostname & URL token patterns
  2. TLS certificate metadata (self-signed, Let's Encrypt staging, non-prod SANs, OV/EV vs DV validity)
  3. HTTP headers, robots.txt disallow-all, and HTML DOM banner/title cues

Any non-production asset reachable on the public internet is flagged with
`is_exposed_non_prod = True` alongside full `env_evidence_json`.
"""

from __future__ import annotations

import ipaddress
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from app.models.asset import AssetEnvironment, NON_PROD_ENVIRONMENTS

_ACTIVE_CLASSES: Tuple[str, ...] = (
    AssetEnvironment.PRODUCTION.value,
    AssetEnvironment.UAT.value,
    AssetEnvironment.QA.value,
    AssetEnvironment.DEVELOPMENT.value,
    AssetEnvironment.TESTING.value,
    AssetEnvironment.SANDBOX.value,
)

# Token lists matched on hostname/URL label boundaries (split on '.', '-', '_', '/')
_ENV_HOSTNAME_TOKENS: Dict[str, Tuple[str, ...]] = {
    AssetEnvironment.UAT.value: (
        "uat",
        "uat1",
        "uat2",
        "preprod",
        "pre-prod",
        "staging",
        "stage",
        "stg",
        "sit",
        "acceptance",
    ),
    AssetEnvironment.QA.value: (
        "qa",
        "qa1",
        "qa2",
        "qas",
        "quality",
        "regression",
    ),
    AssetEnvironment.DEVELOPMENT.value: (
        "dev",
        "dev1",
        "dev2",
        "develop",
        "development",
        "alpha",
        "poc",
        "lab",
        "experimental",
    ),
    AssetEnvironment.TESTING.value: (
        "test",
        "test1",
        "testing",
        "beta",
        "loadtest",
        "perf",
        "mock",
        "demo",
    ),
    AssetEnvironment.SANDBOX.value: (
        "sandbox",
        "sbx",
        "playground",
        "try",
    ),
    AssetEnvironment.PRODUCTION.value: (
        "prod",
        "production",
        "live",
        "www",
        "netbanking",
        "banking",
        "pay",
        "api",
        "offers",
        "promo",
    ),
}

# HTML DOM / Title banner regexes for explicit environment cues
_DOM_ENV_PATTERNS: List[Tuple[re.Pattern[str], str, float, str]] = [
    (
        re.compile(r"\b(uat\s+environment|uat\s+portal|user\s+acceptance|pre-?prod|staging\s+environment)\b", re.IGNORECASE),
        AssetEnvironment.UAT.value,
        2.8,
        "HTML content displays UAT/staging banner or title cue",
    ),
    (
        re.compile(r"\b(qa\s+environment|qa\s+portal|qa\s+build|quality\s+assurance\s+portal)\b", re.IGNORECASE),
        AssetEnvironment.QA.value,
        2.8,
        "HTML content displays QA environment cue",
    ),
    (
        re.compile(r"\b(development\s+build|dev\s+environment|dev\s+portal|debug\s+mode)\b", re.IGNORECASE),
        AssetEnvironment.DEVELOPMENT.value,
        2.8,
        "HTML content displays Development/Debug cue",
    ),
    (
        re.compile(r"\b(test\s+portal|testing\s+environment|beta\s+environment|do\s+not\s+use\s+real\s+credentials)\b", re.IGNORECASE),
        AssetEnvironment.TESTING.value,
        2.6,
        "HTML content displays Test/Beta environment warning",
    ),
    (
        re.compile(r"\b(sandbox\s+environment|sandbox\s+portal|api\s+sandbox|developer\s+sandbox)\b", re.IGNORECASE),
        AssetEnvironment.SANDBOX.value,
        2.8,
        "HTML content displays Sandbox environment cue",
    ),
]

_ROBOTS_DISALLOW_ALL_RE = re.compile(
    r"user-agent\s*:\s*\*\s*(?:\r?\n)+\s*disallow\s*:\s*/\s*(?:$|\r?\n)",
    re.IGNORECASE,
)


def _strip_primary_domain_suffix(
    hostname: str,
    primary_domains: Iterable[str] = (),
) -> str:
    """
    Remove a matching registered primary domain suffix so tokens inside an org's
    base domain (e.g. 'demo-bank.sandbox.local' or 'devcorp.in') do not falsely
    classify production subdomains like 'netbanking.demo-bank.sandbox.local' as Sandbox/Dev.
    """
    cleaned = hostname.strip().lower().rstrip(".")
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    host_part = cleaned.split("/", 1)[0].split(":", 1)[0]

    # Always strip well-known sandbox base suffix if present as a base domain
    candidates = sorted(
        {d.strip().lower().rstrip(".") for d in primary_domains if d and d.strip()}
        | {"demo-bank.sandbox.local"},
        key=len,
        reverse=True,
    )
    for primary in candidates:
        if host_part == primary:
            return ""
        if host_part.endswith(f".{primary}"):
            return host_part[: -(len(primary) + 1)]
        if f".{primary}." in host_part:
            # Handle CDN CNAMEs wrapping the org domain (e.g. corporate.demo-bank.sandbox.local.akamaiedge.net)
            return host_part.replace(f".{primary}.", ".")
        if host_part.startswith(f"{primary}."):
            return host_part[len(primary) + 1 :]
    return host_part


def _tokenize_hostname(
    hostname: str,
    primary_domains: Iterable[str] = (),
) -> List[str]:
    """Split a hostname's subdomain prefix (or full host if no primary suffix) into tokens."""
    prefix = _strip_primary_domain_suffix(hostname, primary_domains)
    if not prefix:
        return []
    return [tok for tok in re.split(r"[.\-_]+", prefix) if tok]


def detect_non_prod_hostname_env(
    hostname: str,
    primary_domains: Iterable[str] = (),
) -> Optional[str]:
    """
    Quick helper returning the non-production environment name (e.g. 'UAT', 'Sandbox')
    if a hostname clearly contains a non-prod token, otherwise None.
    """
    tokens = set(_tokenize_hostname(hostname, primary_domains))
    for env_name in (
        AssetEnvironment.UAT.value,
        AssetEnvironment.SANDBOX.value,
        AssetEnvironment.QA.value,
        AssetEnvironment.DEVELOPMENT.value,
        AssetEnvironment.TESTING.value,
    ):
        for kw in _ENV_HOSTNAME_TOKENS[env_name]:
            if kw in tokens:
                return env_name
    return None


def _has_public_ip(ip_addresses: Sequence[str]) -> bool:
    for ip_str in ip_addresses:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            if not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            ):
                return True
        except ValueError:
            continue
    return False


def _cert_validity_days(tls_metadata: Dict[str, Any]) -> Optional[int]:
    not_before = tls_metadata.get("not_before")
    not_after = tls_metadata.get("not_after")
    if not not_before or not not_after:
        return None
    try:
        dt_start = datetime.fromisoformat(str(not_before).replace("Z", "+00:00"))
        dt_end = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
        return max(0, int((dt_end - dt_start).total_seconds() // 86400))
    except ValueError:
        return None


@dataclass
class EnvironmentSignal:
    """Single auditable feature contributing to environment classification."""

    feature: str
    category: str
    target_env: str
    weight: float
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feature": self.feature,
            "category": self.category,
            "target_env": self.target_env,
            "weight": round(self.weight, 3),
            "detail": self.detail,
        }


@dataclass
class EnvironmentClassificationResult:
    """Output of EnvironmentClassifier for one external asset."""

    environment: str
    env_confidence: float
    is_exposed_non_prod: bool
    env_evidence_json: List[Dict[str, Any]] = field(default_factory=list)
    class_probabilities: Dict[str, float] = field(default_factory=dict)


class EnvironmentClassifier:
    """
    Weighted-feature + logistic softmax hybrid classifier for lifecycle environments.

    Every feature weight is explicit and logged into `env_evidence_json` so
    security analysts and auditors can verify exactly why an asset was labeled
    Production vs. UAT / QA / Development / Testing / Sandbox.
    """

    def __init__(
        self,
        *,
        primary_domains: Iterable[str] = (),
        expected_tls_orgs: Iterable[str] = (),
    ) -> None:
        self.primary_domains: Set[str] = {
            d.strip().lower().rstrip(".") for d in primary_domains if d and d.strip()
        }
        self.expected_tls_orgs: List[str] = [
            o.strip().lower() for o in expected_tls_orgs if o and o.strip()
        ]

    @staticmethod
    def _softmax(logits: Dict[str, float]) -> Dict[str, float]:
        max_logit = max(logits.values())
        exps = {k: math.exp(v - max_logit) for k, v in logits.items()}
        total = sum(exps.values()) or 1.0
        return {k: round(v / total, 4) for k, v in exps.items()}

    def classify(
        self,
        *,
        hostname: str,
        final_url: Optional[str] = None,
        ip_addresses: Sequence[str] = (),
        cname_records: Sequence[str] = (),
        tls_metadata: Optional[Dict[str, Any]] = None,
        http_status: Optional[int] = None,
        response_headers: Optional[Dict[str, str]] = None,
        page_title: Optional[str] = None,
        html_body: Optional[str] = None,
        robots_txt: Optional[str] = None,
        cdn_waf: Optional[str] = None,
    ) -> EnvironmentClassificationResult:
        """Evaluate all passive cues and classify asset environment with audit evidence."""
        norm_host = hostname.strip().lower().rstrip(".")
        tls = tls_metadata or {}
        headers_lower = {k.lower(): str(v) for k, v in (response_headers or {}).items()}

        # Small neutral prior; Production has slight baseline prior only when features exist
        logits: Dict[str, float] = {env: 0.0 for env in _ACTIVE_CLASSES}
        signals: List[EnvironmentSignal] = []

        def _add_signal(
            feature: str,
            category: str,
            target_env: str,
            weight: float,
            detail: str,
        ) -> None:
            logits[target_env] += weight
            signals.append(
                EnvironmentSignal(
                    feature=feature,
                    category=category,
                    target_env=target_env,
                    weight=weight,
                    detail=detail,
                )
            )

        # ------------------------------------------------------------------
        # 1. Hostname & URL Pattern Signals
        # ------------------------------------------------------------------
        host_tokens = _tokenize_hostname(norm_host, self.primary_domains)
        url_tokens = _tokenize_hostname(final_url, self.primary_domains) if final_url else []
        all_tokens = set(host_tokens) | set(url_tokens)

        if norm_host in self.primary_domains:
            _add_signal(
                feature="primary_apex_domain",
                category="hostname_url",
                target_env=AssetEnvironment.PRODUCTION.value,
                weight=3.2,
                detail=f"'{norm_host}' is a registered primary apex production domain.",
            )

        matched_non_prod_hostname = False
        for env_name in (
            AssetEnvironment.UAT.value,
            AssetEnvironment.QA.value,
            AssetEnvironment.DEVELOPMENT.value,
            AssetEnvironment.TESTING.value,
            AssetEnvironment.SANDBOX.value,
        ):
            for kw in _ENV_HOSTNAME_TOKENS[env_name]:
                if kw in all_tokens:
                    matched_non_prod_hostname = True
                    _add_signal(
                        feature=f"hostname_{env_name.lower()}_token",
                        category="hostname_url",
                        target_env=env_name,
                        weight=3.6,
                        detail=f"Hostname/URL '{norm_host}' contains explicit {env_name} token '{kw}'.",
                    )
                    break

        if not matched_non_prod_hostname:
            for kw in _ENV_HOSTNAME_TOKENS[AssetEnvironment.PRODUCTION.value]:
                if kw in all_tokens:
                    _add_signal(
                        feature="hostname_prod_token",
                        category="hostname_url",
                        target_env=AssetEnvironment.PRODUCTION.value,
                        weight=2.2,
                        detail=f"Hostname '{norm_host}' contains customer-facing production token '{kw}'.",
                    )
                    break

        # Also check CNAME targets for non-prod cloud buckets / staging endpoints
        cname_blob = " ".join(cname_records).lower()
        if cname_blob and not matched_non_prod_hostname:
            cname_env = detect_non_prod_hostname_env(cname_blob, self.primary_domains)
            if cname_env:
                _add_signal(
                    feature="cname_non_prod_target",
                    category="hostname_url",
                    target_env=cname_env,
                    weight=2.4,
                    detail=f"CNAME target '{cname_records[0]}' references a {cname_env} resource.",
                )

        # ------------------------------------------------------------------
        # 2. TLS Certificate Signals
        # ------------------------------------------------------------------
        if tls:
            issuer_cn = str(tls.get("issuer_cn") or "")
            issuer_org = str(tls.get("issuer_org") or "")
            subject_cn = str(tls.get("subject_cn") or "")
            subject_org = str(tls.get("subject_org") or "")
            chain_verified = tls.get("chain_verified", True)
            issuer_blob = f"{issuer_cn} {issuer_org}".lower()

            if chain_verified is False or (
                issuer_cn and subject_cn and issuer_cn.lower() == subject_cn.lower()
            ):
                _add_signal(
                    feature="tls_self_signed_or_untrusted",
                    category="tls_certificate",
                    target_env=AssetEnvironment.DEVELOPMENT.value,
                    weight=2.2,
                    detail="TLS certificate is self-signed or fails chain verification.",
                )

            if "staging" in issuer_blob or "fake le" in issuer_blob:
                _add_signal(
                    feature="tls_letsencrypt_staging_ca",
                    category="tls_certificate",
                    target_env=AssetEnvironment.TESTING.value,
                    weight=3.2,
                    detail=f"TLS certificate issued by staging/test CA ('{issuer_cn or issuer_org}').",
                )

            # Inspect SANs for non-prod hostnames
            sans = [str(s).lower() for s in (tls.get("sans") or [])]
            for san in sans:
                san_env = detect_non_prod_hostname_env(san, self.primary_domains)
                if san_env:
                    _add_signal(
                        feature="tls_non_prod_san",
                        category="tls_certificate",
                        target_env=san_env,
                        weight=1.4,
                        detail=f"TLS certificate SAN '{san}' indicates {san_env} usage.",
                    )
                    break

            # Validity & OV/EV bank organization check
            validity_days = _cert_validity_days(tls)
            if validity_days is not None and validity_days <= 95 and not subject_org:
                # Short-lived free DV cert without bank Legal Org field
                target_non_prod = (
                    detect_non_prod_hostname_env(norm_host, self.primary_domains)
                    or AssetEnvironment.UAT.value
                )
                _add_signal(
                    feature="tls_short_validity_dv_cert",
                    category="tls_certificate",
                    target_env=target_non_prod,
                    weight=0.75,
                    detail=(
                        f"Short-lived ({validity_days}-day) DV certificate without legal "
                        f"Subject Organization (O) field (Issuer: {issuer_org or issuer_cn or 'Unknown'})."
                    ),
                )
            elif subject_org and (
                not self.expected_tls_orgs
                or any(exp in subject_org.lower() or subject_org.lower() in exp for exp in self.expected_tls_orgs)
            ):
                _add_signal(
                    feature="tls_ov_ev_legal_entity_cert",
                    category="tls_certificate",
                    target_env=AssetEnvironment.PRODUCTION.value,
                    weight=1.4,
                    detail=(
                        f"TLS certificate carries verified bank legal entity '{subject_org}' "
                        f"(typical of production OV/EV certificates)."
                    ),
                )

        # ------------------------------------------------------------------
        # 3. HTTP Headers, robots.txt & HTML DOM Cues
        # ------------------------------------------------------------------
        # Explicit environment header (e.g. X-Environment: uat)
        for env_hdr in ("x-environment", "x-env", "x-app-env", "x-stage"):
            if env_hdr in headers_lower:
                raw_val = headers_lower[env_hdr].strip().lower()
                mapped_env = detect_non_prod_hostname_env(raw_val)
                if mapped_env:
                    _add_signal(
                        feature="http_explicit_env_header",
                        category="http_headers",
                        target_env=mapped_env,
                        weight=3.0,
                        detail=f"HTTP header '{env_hdr}: {headers_lower[env_hdr]}' explicitly declares {mapped_env}.",
                    )
                elif raw_val in {"prod", "production", "live"}:
                    _add_signal(
                        feature="http_explicit_prod_header",
                        category="http_headers",
                        target_env=AssetEnvironment.PRODUCTION.value,
                        weight=2.4,
                        detail=f"HTTP header '{env_hdr}: {headers_lower[env_hdr]}' declares Production.",
                    )

        # X-Robots-Tag: noindex
        x_robots = headers_lower.get("x-robots-tag", "").lower()
        if "noindex" in x_robots:
            preferred_non_prod = (
                detect_non_prod_hostname_env(norm_host, self.primary_domains)
                or AssetEnvironment.UAT.value
            )
            _add_signal(
                feature="http_x_robots_noindex",
                category="http_headers",
                target_env=preferred_non_prod,
                weight=1.3,
                detail=f"HTTP header 'X-Robots-Tag: {headers_lower['x-robots-tag']}' suppresses search indexing (common on non-prod portals).",
            )

        # Debug headers
        for dbg_hdr in ("x-debug", "x-debug-token", "x-debug-token-link", "x-django-debug"):
            if dbg_hdr in headers_lower:
                _add_signal(
                    feature="http_debug_header_exposed",
                    category="http_headers",
                    target_env=AssetEnvironment.DEVELOPMENT.value,
                    weight=2.4,
                    detail=f"Debug header '{dbg_hdr}' is exposed in HTTP responses.",
                )

        # robots.txt disallow-all
        if robots_txt and _ROBOTS_DISALLOW_ALL_RE.search(robots_txt):
            preferred_non_prod = (
                detect_non_prod_hostname_env(norm_host, self.primary_domains)
                or AssetEnvironment.UAT.value
            )
            _add_signal(
                feature="robots_txt_disallow_all",
                category="robots_txt",
                target_env=preferred_non_prod,
                weight=1.2,
                detail="robots.txt contains 'User-agent: * / Disallow: /' blocking all search crawlers.",
            )

        # HTML title + DOM banner text cues
        dom_text = f"{page_title or ''}\n{(html_body or '')[:20000]}"
        if dom_text.strip():
            for pattern, target_env, weight, desc in _DOM_ENV_PATTERNS:
                m = pattern.search(dom_text)
                if m:
                    _add_signal(
                        feature=f"html_dom_{target_env.lower()}_banner",
                        category="html_dom",
                        target_env=target_env,
                        weight=weight,
                        detail=f"{desc}: matched '{m.group(0)}'.",
                    )

        # Enterprise WAF/CDN signal (mild Production cue when no non-prod signals exist)
        if cdn_waf and not matched_non_prod_hostname:
            _add_signal(
                feature="enterprise_waf_cdn_fronting",
                category="infrastructure",
                target_env=AssetEnvironment.PRODUCTION.value,
                weight=0.8,
                detail=f"Asset is fronted by enterprise CDN/WAF '{cdn_waf}'.",
            )

        # ------------------------------------------------------------------
        # 4. Softmax Decision & Exposed Non-Production Flagging
        # ------------------------------------------------------------------
        if not signals:
            return EnvironmentClassificationResult(
                environment=AssetEnvironment.UNKNOWN.value,
                env_confidence=0.0,
                is_exposed_non_prod=False,
                env_evidence_json=[
                    {
                        "feature": "insufficient_signals",
                        "category": "classifier",
                        "target_env": AssetEnvironment.UNKNOWN.value,
                        "weight": 0.0,
                        "detail": "No hostname, TLS, HTTP header, or DOM cues were available to classify environment.",
                    }
                ],
                class_probabilities={env: round(1.0 / len(_ACTIVE_CLASSES), 4) for env in _ACTIVE_CLASSES},
            )

        probs = self._softmax(logits)
        predicted_env = max(probs, key=lambda k: probs[k])
        confidence = probs[predicted_env]

        # Public internet reachability check
        is_publicly_reachable = (
            _has_public_ip(ip_addresses)
            or (http_status is not None)
            or bool(cname_records)
        )
        is_exposed_non_prod = (
            predicted_env in NON_PROD_ENVIRONMENTS and is_publicly_reachable
        )

        evidence_list = [sig.to_dict() for sig in signals]
        if is_exposed_non_prod:
            waf_note = (
                f"fronted by {cdn_waf}" if cdn_waf else "with NO WAF/CDN protection detected"
            )
            evidence_list.append(
                {
                    "feature": "exposed_non_prod_alert",
                    "category": "risk_flag",
                    "target_env": predicted_env,
                    "weight": 0.0,
                    "detail": (
                        f"ALERT: Non-production ({predicted_env}) asset '{norm_host}' is reachable "
                        f"on the public internet ({waf_note})."
                    ),
                }
            )

        return EnvironmentClassificationResult(
            environment=predicted_env,
            env_confidence=round(confidence, 4),
            is_exposed_non_prod=is_exposed_non_prod,
            env_evidence_json=evidence_list,
            class_probabilities=probs,
        )
