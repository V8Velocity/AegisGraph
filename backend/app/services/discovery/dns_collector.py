"""
Passive DNS Collector & Cloud/CDN/WAF Provider Inference Engine.

Uses dnspython's async resolver to read public DNS records (A, AAAA, CNAME, NS,
MX, TXT including SPF/DMARC/verification records) and infers DNS provider,
cloud host, CDN/WAF layer, and ASN without touching target application ports.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Dict, List, Optional, Tuple

import dns.asyncresolver
import dns.exception
import dns.resolver

from app.core.guardrails import PassiveGuardrail
from app.services.discovery.types import DNSRecordBundle

logger = logging.getLogger(__name__)

# Substring heuristics mapping CNAME / NS / MX patterns to infrastructure providers
_CDN_WAF_PATTERNS: List[Tuple[str, str]] = [
    ("cloudflare.net", "Cloudflare"),
    ("cloudflare.com", "Cloudflare"),
    ("cdn.cloudflare.net", "Cloudflare"),
    ("akamai.net", "Akamai"),
    ("akamaiedge.net", "Akamai"),
    ("akamaihd.net", "Akamai"),
    ("edgekey.net", "Akamai"),
    ("edgesuite.net", "Akamai"),
    ("cloudfront.net", "AWS CloudFront"),
    ("azurefd.net", "Azure Front Door"),
    ("azureedge.net", "Azure CDN"),
    ("fastly.net", "Fastly"),
    ("incapdns.net", "Imperva Incapsula"),
    ("impervadns.net", "Imperva"),
    ("sucuri.net", "Sucuri WAF"),
    ("stackpathdns.com", "StackPath"),
]

_CLOUD_PROVIDER_PATTERNS: List[Tuple[str, str]] = [
    ("amazonaws.com", "AWS"),
    ("awsglobalaccelerator.com", "AWS"),
    ("cloudfront.net", "AWS"),
    ("elb.amazonaws.com", "AWS"),
    ("s3.amazonaws.com", "AWS"),
    ("azurewebsites.net", "Azure"),
    ("cloudapp.azure.com", "Azure"),
    ("trafficmanager.net", "Azure"),
    ("blob.core.windows.net", "Azure"),
    ("azurefd.net", "Azure"),
    ("googleapis.com", "GCP"),
    ("googleusercontent.com", "GCP"),
    ("run.app", "GCP"),
    ("storage.googleapis.com", "GCP"),
    ("ghs.googlehosted.com", "GCP"),
    ("oraclecloud.com", "Oracle Cloud"),
    ("digitalocean.com", "DigitalOcean"),
    ("herokudns.com", "Heroku / Salesforce"),
    ("netlify.app", "Netlify"),
    ("vercel-dns.com", "Vercel"),
]

_DNS_PROVIDER_PATTERNS: List[Tuple[str, str]] = [
    ("awsdns-", "AWS Route 53"),
    ("ns.cloudflare.com", "Cloudflare DNS"),
    ("akam.net", "Akamai Edge DNS"),
    ("azure-dns.", "Azure DNS"),
    ("googledomains.com", "Google Cloud DNS"),
    ("nsone.net", "NS1"),
    ("ultradns.", "Vercara UltraDNS"),
    ("domaincontrol.com", "GoDaddy DNS"),
    ("registrar-servers.com", "Namecheap DNS"),
]

# Well-known public cloud / CDN IPv4 prefixes for zero-cost offline ASN/provider tagging
_KNOWN_CIDR_HINTS: List[Tuple[str, str, Optional[str], Optional[str]]] = [
    # (CIDR, ASN label, cloud_provider, cdn_waf)
    ("104.16.0.0/12", "AS13335 (Cloudflare, Inc.)", None, "Cloudflare"),
    ("172.64.0.0/13", "AS13335 (Cloudflare, Inc.)", None, "Cloudflare"),
    ("162.158.0.0/15", "AS13335 (Cloudflare, Inc.)", None, "Cloudflare"),
    ("23.32.0.0/11", "AS20940 (Akamai International B.V.)", None, "Akamai"),
    ("23.192.0.0/11", "AS20940 (Akamai International B.V.)", None, "Akamai"),
    ("104.64.0.0/10", "AS20940 (Akamai International B.V.)", None, "Akamai"),
    ("13.126.0.0/15", "AS16509 (Amazon.com, Inc.)", "AWS", None),
    ("13.232.0.0/14", "AS16509 (Amazon.com, Inc.)", "AWS", None),
    ("52.66.0.0/16", "AS16509 (Amazon.com, Inc.)", "AWS", None),
    ("54.230.0.0/16", "AS16509 (Amazon.com, Inc.)", "AWS", "AWS CloudFront"),
    ("20.0.0.0/11", "AS8075 (Microsoft Corporation)", "Azure", None),
    ("34.64.0.0/10", "AS396982 (Google Cloud)", "GCP", None),
    ("35.184.0.0/13", "AS15169 (Google LLC)", "GCP", None),
    ("151.101.0.0/16", "AS54113 (Fastly, Inc.)", None, "Fastly"),
]

_VERIFICATION_PREFIXES = (
    "google-site-verification=",
    "ms=",
    "atlassian-domain-verification=",
    "apple-domain-verification=",
    "facebook-domain-verification=",
    "docusign=",
    "adobe-idp-site-verification=",
    "globalsign-domain-verification=",
    "cisco-ci-domain-verification=",
    "zoho-verification=",
)


def infer_providers_from_dns(bundle: DNSRecordBundle) -> DNSRecordBundle:
    """Enrich a DNSRecordBundle with inferred DNS provider, cloud host, CDN/WAF, and ASN."""
    cname_blob = " ".join(bundle.cname_records).lower()
    ns_blob = " ".join(bundle.ns_records).lower()

    if not bundle.dns_provider:
        for pattern, provider in _DNS_PROVIDER_PATTERNS:
            if pattern in ns_blob:
                bundle.dns_provider = provider
                break

    if not bundle.cdn_waf:
        for pattern, provider in _CDN_WAF_PATTERNS:
            if pattern in cname_blob:
                bundle.cdn_waf = provider
                break

    if not bundle.cloud_provider:
        for pattern, provider in _CLOUD_PROVIDER_PATTERNS:
            if pattern in cname_blob:
                bundle.cloud_provider = provider
                break

    # Fall back to well-known IPv4 CIDR hints
    for ip_str in bundle.a_records:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        for cidr, asn_label, cloud_hint, cdn_hint in _KNOWN_CIDR_HINTS:
            if ip_obj in ipaddress.ip_network(cidr):
                if not bundle.asn:
                    bundle.asn = asn_label
                if not bundle.cloud_provider and cloud_hint:
                    bundle.cloud_provider = cloud_hint
                if not bundle.cdn_waf and cdn_hint:
                    bundle.cdn_waf = cdn_hint
                break

    # Parse TXT records for SPF, DMARC, and third-party SaaS verification tokens
    for txt in bundle.txt_records:
        lower = txt.strip().lower()
        if lower.startswith("v=spf1") and not bundle.spf_record:
            bundle.spf_record = txt
        elif lower.startswith("v=dmarc1") and not bundle.dmarc_record:
            bundle.dmarc_record = txt
        elif any(lower.startswith(prefix) for prefix in _VERIFICATION_PREFIXES):
            if txt not in bundle.verification_records:
                bundle.verification_records.append(txt)

    return bundle


class DNSCollector:
    """Async passive DNS collector using dnspython."""

    def __init__(
        self,
        guardrail: PassiveGuardrail,
        *,
        resolver: Optional[dns.asyncresolver.Resolver] = None,
    ) -> None:
        self.guardrail = guardrail
        if resolver is not None:
            self.resolver = resolver
        else:
            self.resolver = dns.asyncresolver.Resolver(configure=True)
            self.resolver.lifetime = guardrail.dns_timeout_seconds
            self.resolver.timeout = guardrail.dns_timeout_seconds

    async def _query_rrset(self, name: str, rdtype: str) -> List[str]:
        try:
            answers = await self.resolver.resolve(name, rdtype)
            values: List[str] = []
            for rdata in answers:
                text = rdata.to_text().strip()
                if rdtype == "TXT":
                    # Strip surrounding quotes on TXT chunks
                    text = text.replace('" "', "").strip('"')
                elif rdtype in {"CNAME", "NS"}:
                    text = text.rstrip(".").lower()
                elif rdtype == "MX":
                    parts = text.split()
                    text = parts[-1].rstrip(".").lower() if parts else text
                if text and text not in values:
                    values.append(text)
            return values
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.exception.Timeout,
        ):
            return []
        except Exception as exc:  # noqa: BLE001
            logger.debug("DNS %s lookup error for %s: %s", rdtype, name, exc)
            return []

    async def _lookup_asn_cymru(self, ipv4: str) -> Optional[str]:
        """
        Best-effort passive ASN lookup via Team Cymru DNS TXT mapping
        (<reversed-ip>.origin.asn.cymru.com). Costs ₹0 and needs no API key.
        """
        try:
            ip_obj = ipaddress.IPv4Address(ipv4)
            if ip_obj.is_private or ip_obj.is_loopback:
                return None
            reversed_octets = ".".join(reversed(ipv4.split(".")))
            txt_rows = await self._query_rrset(
                f"{reversed_octets}.origin.asn.cymru.com", "TXT"
            )
            if not txt_rows:
                return None
            # Format: "13335 | 104.16.0.0/12 | US | arin | 2014-03-28"
            asn_num = txt_rows[0].split("|")[0].strip()
            if asn_num.isdigit():
                return f"AS{asn_num}"
        except Exception:  # noqa: BLE001
            return None
        return None

    async def collect(self, hostname: str) -> DNSRecordBundle:
        """Passively resolve A, AAAA, CNAME, NS, MX, TXT, and DMARC records."""
        normalized = await self.guardrail.prepare_outbound(
            hostname,
            rate_key=f"dns:{hostname}",
        )

        bundle = DNSRecordBundle(hostname=normalized)
        bundle.a_records = await self._query_rrset(normalized, "A")
        bundle.aaaa_records = await self._query_rrset(normalized, "AAAA")
        bundle.cname_records = await self._query_rrset(normalized, "CNAME")
        bundle.ns_records = await self._query_rrset(normalized, "NS")
        bundle.mx_records = await self._query_rrset(normalized, "MX")
        bundle.txt_records = await self._query_rrset(normalized, "TXT")

        # Check dedicated _dmarc.<hostname> TXT record passively
        dmarc_txts = await self._query_rrset(f"_dmarc.{normalized}", "TXT")
        for record in dmarc_txts:
            if record.lower().startswith("v=dmarc1"):
                bundle.dmarc_record = record
                break

        infer_providers_from_dns(bundle)

        # If ASN is still unknown and we have an IPv4, attempt passive Cymru DNS TXT lookup
        if not bundle.asn and bundle.a_records:
            bundle.asn = await self._lookup_asn_cymru(bundle.a_records[0])

        return bundle
