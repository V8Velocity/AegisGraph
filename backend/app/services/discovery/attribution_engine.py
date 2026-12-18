"""
Multi-Signal Entity Resolution & Shadow Asset Attribution Engine.

Correlates five independent passive signals to determine whether an externally
observed asset belongs to the target organization (`attribution_confidence` 0.0–1.0),
flags uninventoried Shadow Assets (`is_shadow`), and attaches structured audit
`evidence_json` explaining every decision in plain English and machine-readable form.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from app.models.asset import AssetType
from app.services.discovery.types import (
    AttributionResult,
    AttributionSignal,
    HostObservation,
)

# Multi-tenant CDN/Cloud ASNs receive reduced clustering weight to avoid false positives
_SHARED_CDN_ASN_TOKENS = (
    "cloudflare",
    "akamai",
    "fastly",
    "amazon",
    "microsoft",
    "google",
    "as13335",
    "as20940",
    "as54113",
    "as16509",
    "as8075",
    "as15169",
)

_BUCKET_KEYWORDS = (
    "s3.amazonaws.com",
    "s3-",
    ".s3.",
    "blob.core.windows.net",
    "storage.googleapis.com",
    "r2.cloudflarestorage.com",
    "statements-staging",
    "bucket",
)

_PORTAL_KEYWORDS = (
    "netbanking",
    "portal",
    "login",
    "signin",
    "sso",
    "auth",
    "partner",
    "vendor",
    "admin",
    "cards",
    "uat",
    "staging",
    "offers",
    "promo",
    "careers",
    "vpn",
    "webmail",
    "dashboard",
    "banking",
)


def _normalize_org_text(text: str) -> str:
    """Lowercase and strip punctuation/legal suffixes for resilient TLS org comparison."""
    cleaned = re.sub(r"[^a-z0-9\s]", " ", text.lower())
    tokens = [
        t
        for t in cleaned.split()
        if t not in {"ltd", "limited", "inc", "corp", "corporation", "pvt", "private", "llc"}
    ]
    return " ".join(tokens)


def _ipv4_slash24(ip_str: str) -> Optional[str]:
    try:
        ip_obj = ipaddress.ip_address(ip_str)
        if isinstance(ip_obj, ipaddress.IPv4Address):
            parts = ip_str.split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except ValueError:
        return None
    return None


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _matches_cmdb(hostname: str, known_inventory: Sequence[str]) -> Optional[str]:
    """Return matching CMDB entry if hostname is registered in known_inventory."""
    norm_host = hostname.strip().lower().rstrip(".")
    for raw_entry in known_inventory:
        entry = raw_entry.strip().lower().rstrip(".")
        if not entry:
            continue
        if entry.startswith("*."):
            base = entry[2:]
            if norm_host.endswith(f".{base}"):
                return raw_entry
        elif norm_host == entry:
            return raw_entry
    return None


def classify_asset_type(
    obs: HostObservation,
    primary_domains: Set[str],
) -> str:
    """Classify asset into domain, subdomain, ip, portal, or bucket."""
    host = obs.hostname.lower().rstrip(".")

    if _is_ip_literal(host):
        return AssetType.IP.value

    # Cloud storage bucket check (via CNAME target or explicit bucket naming)
    cnames = " ".join(obs.dns.cname_records).lower() if obs.dns else ""
    if any(kw in cnames for kw in _BUCKET_KEYWORDS) or "bucket" in host:
        return AssetType.BUCKET.value

    if host in primary_domains:
        return AssetType.DOMAIN.value

    # Portal check (hostname keywords or HTML title indicators)
    title = (obs.http_tls.page_title or "").lower() if obs.http_tls else ""
    if any(kw in host for kw in _PORTAL_KEYWORDS) or any(
        kw in title for kw in ("login", "sign in", "portal", "netbanking", "banking", "partner")
    ):
        return AssetType.PORTAL.value

    return AssetType.SUBDOMAIN.value


class AttributionEngine:
    """
    Correlates multiple passive OSINT signals to score organizational ownership
    and detect Shadow Assets with auditable evidence payloads.
    """

    SHADOW_CONFIDENCE_THRESHOLD = 0.35

    def __init__(
        self,
        *,
        org_name: str,
        primary_domains: Iterable[str],
        allowed_scope: Iterable[str],
        known_inventory: Optional[Iterable[str]] = None,
        expected_tls_orgs: Optional[Iterable[str]] = None,
        brand_favicon_hashes: Optional[Iterable[str]] = None,
    ) -> None:
        self.org_name = org_name
        self.primary_domains: Set[str] = {
            d.strip().lower().rstrip(".") for d in primary_domains if d and d.strip()
        }
        self.allowed_scope: List[str] = [
            s.strip().lower().rstrip(".") for s in allowed_scope if s and s.strip()
        ]
        self.known_inventory: List[str] = [
            k.strip().lower().rstrip(".") for k in (known_inventory or []) if k and k.strip()
        ]
        self.expected_tls_orgs: List[str] = [
            o.strip() for o in (expected_tls_orgs or []) if o and o.strip()
        ]
        if org_name and org_name not in self.expected_tls_orgs:
            self.expected_tls_orgs.append(org_name)

        self.seed_favicon_hashes: Set[str] = {
            str(h).strip() for h in (brand_favicon_hashes or []) if str(h).strip()
        }

    def _build_org_baseline(
        self,
        observations: Sequence[HostObservation],
    ) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
        """
        Pass 1: Learn baseline brand favicon hashes, IP addresses, /24 prefixes,
        and ASNs from known primary/CMDB assets so shadow assets can be correlated.
        """
        known_favicons = set(self.seed_favicon_hashes)
        known_ips: Set[str] = set()
        known_prefixes: Set[str] = set()
        known_asns: Set[str] = set()

        for obs in observations:
            host = obs.hostname.lower().rstrip(".")
            is_baseline = (host in self.primary_domains) or (
                _matches_cmdb(host, self.known_inventory) is not None
            )
            if not is_baseline:
                continue

            if obs.http_tls and obs.http_tls.favicon_hash:
                known_favicons.add(str(obs.http_tls.favicon_hash))
            if obs.dns:
                for ip in obs.dns.ip_addresses:
                    known_ips.add(ip)
                    prefix = _ipv4_slash24(ip)
                    if prefix:
                        known_prefixes.add(prefix)
                if obs.dns.asn:
                    known_asns.add(obs.dns.asn.lower())

        return known_favicons, known_ips, known_prefixes, known_asns

    def _score_domain_ownership(self, obs: HostObservation) -> AttributionSignal:
        host = obs.hostname.lower().rstrip(".")
        if host in self.primary_domains:
            return AttributionSignal(
                name="domain_ownership",
                matched=True,
                weight=0.35,
                max_weight=0.35,
                source="organization_scope",
                detail=f"'{host}' is a registered primary domain of {self.org_name}.",
            )

        for primary in sorted(self.primary_domains):
            if host.endswith(f".{primary}"):
                # Subtle realistic boost when DNS SPF/TXT/NS also corroborates primary domain
                has_txt_corroboration = bool(
                    obs.dns and primary in " ".join(obs.dns.txt_records).lower()
                )
                weight = 0.34 if has_txt_corroboration else 0.30
                return AttributionSignal(
                    name="domain_ownership",
                    matched=True,
                    weight=weight,
                    max_weight=0.35,
                    source="dns_hierarchy",
                    detail=(
                        f"'{host}' is a direct subdomain under '{primary}' corroborated by DNS TXT/SPF records."
                        if has_txt_corroboration
                        else f"'{host}' is a direct subdomain under primary domain '{primary}'."
                    ),
                )

        # Check SPF/DMARC or TXT verification referencing primary domain
        if obs.dns:
            txt_blob = " ".join(obs.dns.txt_records).lower()
            for primary in sorted(self.primary_domains):
                if primary in txt_blob:
                    return AttributionSignal(
                        name="domain_ownership",
                        matched=True,
                        weight=0.20,
                        max_weight=0.35,
                        source="passive_dns_txt",
                        detail=f"DNS TXT/SPF records for '{host}' reference primary domain '{primary}'.",
                    )

        return AttributionSignal(
            name="domain_ownership",
            matched=False,
            weight=0.0,
            max_weight=0.35,
            source="dns_hierarchy",
            detail=f"'{host}' is not a direct subdomain of registered primary domains.",
        )

    def _score_tls_org(self, obs: HostObservation) -> AttributionSignal:
        tls_meta = obs.http_tls.tls_metadata if obs.http_tls else {}
        subject_org = str(tls_meta.get("subject_org") or "").strip()

        if subject_org:
            norm_subject = _normalize_org_text(subject_org)
            for expected in self.expected_tls_orgs:
                norm_expected = _normalize_org_text(expected)
                if norm_expected and (
                    norm_expected == norm_subject
                    or norm_expected in norm_subject
                    or norm_subject in norm_expected
                ):
                    return AttributionSignal(
                        name="tls_org_match",
                        matched=True,
                        weight=0.25,
                        max_weight=0.25,
                        source="tls_certificate",
                        detail=(
                            f"TLS certificate Subject Organization '{subject_org}' matches "
                            f"authorized legal entity '{expected}'."
                        ),
                    )

        return AttributionSignal(
            name="tls_org_match",
            matched=False,
            weight=0.0,
            max_weight=0.25,
            source="tls_certificate",
            detail=(
                f"TLS Subject Organization '{subject_org or 'not present'}' did not match "
                f"known legal entities for {self.org_name}."
            ),
        )

    def _score_san_overlap(self, obs: HostObservation) -> AttributionSignal:
        all_sans: Set[str] = set()
        if obs.http_tls and obs.http_tls.tls_metadata:
            for san in obs.http_tls.tls_metadata.get("sans", []):
                all_sans.add(str(san).lower().lstrip("*."))
        for ct_rec in obs.ct_records:
            for san in ct_rec.sans:
                all_sans.add(str(san).lower().lstrip("*."))

        matched_primary_sans = sorted(
            {
                san
                for san in all_sans
                if any(
                    san == primary or san.endswith(f".{primary}")
                    for primary in self.primary_domains
                )
            }
        )

        # Require SAN overlap covering a primary domain or sibling subdomain beyond just itself
        other_org_sans = [s for s in matched_primary_sans if s != obs.hostname.lower()]
        if other_org_sans:
            preview = ", ".join(other_org_sans[:4])
            return AttributionSignal(
                name="san_overlap",
                matched=True,
                weight=0.15,
                max_weight=0.15,
                source="ct_and_tls_sans",
                detail=f"Certificate SANs overlap with organization domain(s): {preview}.",
            )
        if matched_primary_sans:
            return AttributionSignal(
                name="san_overlap",
                matched=True,
                weight=0.10,
                max_weight=0.15,
                source="ct_and_tls_sans",
                detail=f"Certificate SAN confirms hostname '{obs.hostname}' under organization scope.",
            )

        return AttributionSignal(
            name="san_overlap",
            matched=False,
            weight=0.0,
            max_weight=0.15,
            source="ct_and_tls_sans",
            detail="No certificate SAN overlap with organization primary domains observed.",
        )

    def _score_asn_ip_cluster(
        self,
        obs: HostObservation,
        known_ips: Set[str],
        known_prefixes: Set[str],
        known_asns: Set[str],
    ) -> AttributionSignal:
        if not obs.dns:
            return AttributionSignal(
                name="asn_ip_cluster",
                matched=False,
                weight=0.0,
                max_weight=0.15,
                source="passive_dns",
                detail="No DNS IP or ASN telemetry available for clustering.",
            )

        host_ips = obs.dns.ip_addresses
        shared_ips = [ip for ip in host_ips if ip in known_ips]
        if shared_ips:
            return AttributionSignal(
                name="asn_ip_cluster",
                matched=True,
                weight=0.15,
                max_weight=0.15,
                source="passive_dns_ip_cluster",
                detail=f"Shares exact IP address ({shared_ips[0]}) with known {self.org_name} infrastructure.",
            )

        for ip in host_ips:
            prefix = _ipv4_slash24(ip)
            if prefix and prefix in known_prefixes:
                return AttributionSignal(
                    name="asn_ip_cluster",
                    matched=True,
                    weight=0.12,
                    max_weight=0.15,
                    source="passive_dns_subnet_cluster",
                    detail=f"IP {ip} resides in the same /24 subnet ({prefix}) as known organization assets.",
                )

        if obs.dns.asn and obs.dns.asn.lower() in known_asns:
            is_shared_cdn = any(
                tok in obs.dns.asn.lower() for tok in _SHARED_CDN_ASN_TOKENS
            )
            weight = 0.08 if is_shared_cdn else 0.12
            qualifier = "shared edge/CDN" if is_shared_cdn else "organization-clustered"
            return AttributionSignal(
                name="asn_ip_cluster",
                matched=True,
                weight=weight,
                max_weight=0.15,
                source="passive_dns_asn",
                detail=f"Hosted on {qualifier} ASN '{obs.dns.asn}' shared with primary assets.",
            )

        return AttributionSignal(
            name="asn_ip_cluster",
            matched=False,
            weight=0.0,
            max_weight=0.15,
            source="passive_dns",
            detail="IP/ASN does not cluster with known baseline infrastructure.",
        )

    def _score_favicon_hash(
        self,
        obs: HostObservation,
        known_favicons: Set[str],
    ) -> AttributionSignal:
        fav_hash = obs.http_tls.favicon_hash if obs.http_tls else None
        if fav_hash and str(fav_hash) in known_favicons:
            return AttributionSignal(
                name="favicon_hash_match",
                matched=True,
                weight=0.20,
                max_weight=0.20,
                source="http_favicon_mmh3",
                detail=(
                    f"MurmurHash3 favicon fingerprint ({fav_hash}) identically matches "
                    f"{self.org_name}'s verified brand favicon."
                ),
            )

        return AttributionSignal(
            name="favicon_hash_match",
            matched=False,
            weight=0.0,
            max_weight=0.20,
            source="http_favicon_mmh3",
            detail=(
                f"Favicon MurmurHash3 ({fav_hash or 'unavailable'}) did not match "
                f"baseline brand favicon hashes."
            ),
        )

    def attribute_batch(
        self,
        observations: Sequence[HostObservation],
    ) -> List[AttributionResult]:
        """Score a batch of HostObservations, returning attributed assets with full evidence."""
        known_favicons, known_ips, known_prefixes, known_asns = self._build_org_baseline(
            observations
        )
        now_iso = datetime.now(timezone.utc).isoformat()
        results: List[AttributionResult] = []

        for obs in observations:
            signals: List[AttributionSignal] = [
                self._score_domain_ownership(obs),
                self._score_tls_org(obs),
                self._score_san_overlap(obs),
                self._score_asn_ip_cluster(obs, known_ips, known_prefixes, known_asns),
                self._score_favicon_hash(obs, known_favicons),
            ]

            raw_score = sum(sig.weight for sig in signals)
            confidence = round(min(1.0, raw_score), 4)
            confidence_band = (
                "high" if confidence >= 0.80 else "medium" if confidence >= 0.50 else "low"
            )

            asset_type = classify_asset_type(obs, self.primary_domains)

            # Shadow Asset determination
            cmdb_match = _matches_cmdb(obs.hostname, self.known_inventory)
            if self.known_inventory:
                is_in_known = cmdb_match is not None
                shadow_reason = (
                    f"Matched authorized CMDB inventory entry '{cmdb_match}'."
                    if is_in_known
                    else "Not found in the organization's registered CMDB known_inventory seed list."
                )
            else:
                is_in_known = obs.hostname.lower().rstrip(".") in self.primary_domains
                shadow_reason = (
                    "Registered primary domain baseline."
                    if is_in_known
                    else "No CMDB inventory provided; discovered outside registered primary domains."
                )

            is_shadow = (not is_in_known) and (confidence >= self.SHADOW_CONFIDENCE_THRESHOLD)

            matched_signals = [s for s in signals if s.matched]
            matched_names = ", ".join(s.name for s in matched_signals) or "none"
            shadow_label = "SHADOW ASSET (uninventoried)" if is_shadow else "Known inventory asset"
            summary_text = (
                f"{obs.hostname} is classified as a {shadow_label} ({asset_type}) for "
                f"{self.org_name} with {confidence:.0%} ({confidence_band}) attribution "
                f"confidence based on {len(matched_signals)} corroborated signal(s): {matched_names}."
            )

            ip_addresses = obs.dns.ip_addresses if obs.dns else []
            asn = obs.dns.asn if obs.dns else None
            cloud_provider = obs.dns.cloud_provider if obs.dns else None
            cdn_waf = (
                (obs.http_tls.waf_cdn_detected if obs.http_tls else None)
                or (obs.dns.cdn_waf if obs.dns else None)
            )
            tls_metadata = dict(obs.http_tls.tls_metadata) if obs.http_tls else {}
            favicon_hash = obs.http_tls.favicon_hash if obs.http_tls else None

            attribution_signals_json: Dict[str, Any] = {
                "score": confidence,
                "confidence_band": confidence_band,
                "matched_count": len(matched_signals),
                "total_signals_evaluated": len(signals),
                "signals": [s.to_dict() for s in signals],
            }

            evidence_json: Dict[str, Any] = {
                "summary": summary_text,
                "attribution_confidence": confidence,
                "confidence_band": confidence_band,
                "discovery_sources": sorted(set(obs.discovery_sources)),
                "matched_signals": [s.to_dict() for s in matched_signals],
                "all_signals": [s.to_dict() for s in signals],
                "shadow_assessment": {
                    "is_shadow": is_shadow,
                    "reason": shadow_reason,
                    "matched_cmdb_entry": cmdb_match,
                },
                "dns_evidence": {
                    "a_records": obs.dns.a_records if obs.dns else [],
                    "aaaa_records": obs.dns.aaaa_records if obs.dns else [],
                    "cname_records": obs.dns.cname_records if obs.dns else [],
                    "ns_records": obs.dns.ns_records if obs.dns else [],
                    "mx_records": obs.dns.mx_records if obs.dns else [],
                    "spf_record": obs.dns.spf_record if obs.dns else None,
                    "dmarc_record": obs.dns.dmarc_record if obs.dns else None,
                    "dns_provider": obs.dns.dns_provider if obs.dns else None,
                },
                "http_evidence": {
                    "http_status": obs.http_tls.http_status if obs.http_tls else None,
                    "final_url": obs.http_tls.final_url if obs.http_tls else None,
                    "page_title": obs.http_tls.page_title if obs.http_tls else None,
                    "server_header": obs.http_tls.server_header if obs.http_tls else None,
                    "security_headers": obs.http_tls.security_headers if obs.http_tls else {},
                    "waf_evidence": obs.http_tls.waf_evidence if obs.http_tls else [],
                },
                "ct_certificate_count": len(obs.ct_records),
                "collected_at": now_iso,
            }

            raw_state_json: Dict[str, Any] = {
                "hostname": obs.hostname,
                "asset_type": asset_type,
                "is_shadow": is_shadow,
                "attribution_confidence": confidence,
                "ip_addresses": ip_addresses,
                "asn": asn,
                "cloud_provider": cloud_provider,
                "cdn_waf": cdn_waf,
                "favicon_hash": favicon_hash,
                "tls_metadata": tls_metadata,
                "dns": evidence_json["dns_evidence"],
                "http": evidence_json["http_evidence"],
                "captured_at": now_iso,
            }

            results.append(
                AttributionResult(
                    hostname=obs.hostname,
                    asset_type=asset_type,
                    is_shadow=is_shadow,
                    attribution_confidence=confidence,
                    attribution_signals_json=attribution_signals_json,
                    ip_addresses=ip_addresses,
                    asn=asn,
                    cloud_provider=cloud_provider,
                    cdn_waf=cdn_waf,
                    tls_metadata_json=tls_metadata,
                    favicon_hash=favicon_hash,
                    evidence_json=evidence_json,
                    raw_state_json=raw_state_json,
                )
            )

        return results
