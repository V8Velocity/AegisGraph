"""Shared typed data models passed between discovery collectors and attribution engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Dict, List, Optional

if TYPE_CHECKING:
    from app.services.api_inventory.types import WebForensicsBundle


@dataclass
class CTCertificateRecord:
    """Normalized Certificate Transparency log entry from crt.sh."""

    cert_id: Optional[str] = None
    common_name: Optional[str] = None
    issuer_name: Optional[str] = None
    not_before: Optional[str] = None
    not_after: Optional[str] = None
    serial_number: Optional[str] = None
    sans: List[str] = field(default_factory=list)


@dataclass
class CTDiscoveryResult:
    """Aggregated CT discovery output for a seed domain."""

    seed_domain: str
    discovered_hostnames: List[str] = field(default_factory=list)
    certificates_by_host: Dict[str, List[CTCertificateRecord]] = field(default_factory=dict)
    out_of_scope_sans: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)


@dataclass
class DNSRecordBundle:
    """Passive DNS lookup results and inferred infrastructure providers."""

    hostname: str
    a_records: List[str] = field(default_factory=list)
    aaaa_records: List[str] = field(default_factory=list)
    cname_records: List[str] = field(default_factory=list)
    ns_records: List[str] = field(default_factory=list)
    mx_records: List[str] = field(default_factory=list)
    txt_records: List[str] = field(default_factory=list)
    spf_record: Optional[str] = None
    dmarc_record: Optional[str] = None
    verification_records: List[str] = field(default_factory=list)
    dns_provider: Optional[str] = None
    cloud_provider: Optional[str] = None
    cdn_waf: Optional[str] = None
    asn: Optional[str] = None
    warnings: List[str] = field(default_factory=list)

    @property
    def ip_addresses(self) -> List[str]:
        seen = set()
        combined: List[str] = []
        for ip in [*self.a_records, *self.aaaa_records]:
            if ip not in seen:
                seen.add(ip)
                combined.append(ip)
        return combined


@dataclass
class HTTPTLSMetadata:
    """Non-intrusive HTTP response metadata, TLS cert fields, and MurmurHash3 favicon hash."""

    hostname: str
    http_status: Optional[int] = None
    final_url: Optional[str] = None
    page_title: Optional[str] = None
    server_header: Optional[str] = None
    x_powered_by: Optional[str] = None
    security_headers: Dict[str, str] = field(default_factory=dict)
    response_headers: Dict[str, str] = field(default_factory=dict)
    csp_header: Optional[str] = None
    html_body: Optional[str] = None
    waf_cdn_detected: Optional[str] = None
    waf_evidence: List[str] = field(default_factory=list)
    favicon_hash: Optional[str] = None
    tls_metadata: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)


@dataclass
class HostObservation:
    """Combined passive intelligence gathered for a single external hostname."""

    hostname: str
    discovery_sources: List[str] = field(default_factory=list)
    ct_records: List[CTCertificateRecord] = field(default_factory=list)
    dns: Optional[DNSRecordBundle] = None
    http_tls: Optional[HTTPTLSMetadata] = None
    web_forensics: Optional["WebForensicsBundle"] = None


@dataclass
class AttributionSignal:
    """Single auditable attribution signal contributing to entity resolution."""

    name: str
    matched: bool
    weight: float
    max_weight: float
    source: str
    detail: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "signal": self.name,
            "matched": self.matched,
            "weight": round(self.weight, 4),
            "max_weight": round(self.max_weight, 4),
            "source": self.source,
            "detail": self.detail,
        }


@dataclass
class AttributionResult:
    """Final scored attribution + shadow assessment + structured evidence for one asset."""

    hostname: str
    asset_type: str
    is_shadow: bool
    attribution_confidence: float
    attribution_signals_json: Dict[str, Any]
    ip_addresses: List[str]
    asn: Optional[str]
    cloud_provider: Optional[str]
    cdn_waf: Optional[str]
    tls_metadata_json: Dict[str, Any]
    favicon_hash: Optional[str]
    evidence_json: Dict[str, Any]
    raw_state_json: Dict[str, Any]
