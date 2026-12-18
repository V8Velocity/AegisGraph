"""Unit tests for passive collectors (CT, DNS, HTTP/TLS) and AttributionEngine."""

from __future__ import annotations

import datetime
import json

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from app.core.guardrails import (
    PassiveGuardrail,
    ScanMode,
    TargetAllowlist,
    TargetNotAllowedError,
)
from app.services.discovery.attribution_engine import AttributionEngine
from app.services.discovery.ct_collector import CTCollector
from app.services.discovery.dns_collector import infer_providers_from_dns
from app.services.discovery.http_tls_collector import (
    compute_favicon_mmh3,
    detect_waf_cdn_from_headers,
    parse_x509_certificate,
)
from app.services.discovery.types import (
    CTCertificateRecord,
    DNSRecordBundle,
    HTTPTLSMetadata,
    HostObservation,
)


def _generate_test_cert_der(cn: str, org: str, sans: list[str]) -> bytes:
    """Create an in-memory self-signed DER X.509 certificate for unit testing."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "IN"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=10))
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.mark.asyncio
async def test_ct_collector_parses_sans_and_blocks_out_of_scope_targets() -> None:
    allowlist = TargetAllowlist(
        org_scope=["aubank.in", "*.aubank.in"],
        global_scope=["aubank.in", "*.aubank.in"],
    )
    guardrail = PassiveGuardrail(allowlist=allowlist, mode=ScanMode.SNAPSHOT_REPLAY)

    mock_payload = [
        {
            "id": 1001,
            "common_name": "*.aubank.in",
            "issuer_name": "O=DigiCert Inc",
            "name_value": "aubank.in\n*.aubank.in\nuat-cards.aubank.in\nthirdparty-vendor.com",
            "not_before": "2026-01-01T00:00:00",
            "not_after": "2027-01-01T00:00:00",
            "serial_number": "abc123",
        }
    ]

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=json.dumps(mock_payload))

    transport = httpx.MockTransport(_handler)
    async with httpx.AsyncClient(transport=transport) as mock_client:
        collector = CTCollector(guardrail, http_client=mock_client)

        # Authorized domain succeeds and quarantines thirdparty-vendor.com
        res = await collector.collect("aubank.in")
        assert "aubank.in" in res.discovered_hostnames
        assert "uat-cards.aubank.in" in res.discovered_hostnames
        assert "thirdparty-vendor.com" not in res.discovered_hostnames
        assert "thirdparty-vendor.com" in res.out_of_scope_sans

        # Unauthorized seed domain is hard-blocked BEFORE any HTTP call
        with pytest.raises(TargetNotAllowedError):
            await collector.collect("unauthorized-bank.com")


def test_dns_provider_cloud_cdn_and_spf_dmarc_inference() -> None:
    bundle = DNSRecordBundle(
        hostname="au-statements-staging.aubank.in",
        a_records=["52.66.12.34"],
        cname_records=["au-statements-staging.s3.ap-south-1.amazonaws.com"],
        ns_records=["ns-123.awsdns-45.org"],
        txt_records=[
            "v=spf1 include:_spf.aubank.in -all",
            "v=DMARC1; p=reject; rua=mailto:sec@aubank.in",
            "google-site-verification=xyz987",
        ],
    )
    enriched = infer_providers_from_dns(bundle)
    assert enriched.cloud_provider == "AWS"
    assert enriched.dns_provider == "AWS Route 53"
    assert enriched.asn == "AS16509 (Amazon.com, Inc.)"
    assert enriched.spf_record == "v=spf1 include:_spf.aubank.in -all"
    assert enriched.dmarc_record == "v=DMARC1; p=reject; rua=mailto:sec@aubank.in"
    assert "google-site-verification=xyz987" in enriched.verification_records


def test_http_tls_parsers_and_murmurhash3_favicon() -> None:
    sample_icon = b"\x00\x00\x01\x00AU-BANK-FAVICON-BYTES"
    hash_1 = compute_favicon_mmh3(sample_icon)
    hash_2 = compute_favicon_mmh3(sample_icon)
    assert hash_1 == hash_2
    assert int(hash_1) != 0

    waf, ev = detect_waf_cdn_from_headers(
        {"Server": "cloudflare", "CF-Ray": "8f12c9a0b31e-BOM"}
    )
    assert waf == "Cloudflare"
    assert len(ev) == 2

    der = _generate_test_cert_der(
        cn="netbanking.aubank.in",
        org="AU Small Finance Bank Limited",
        sans=["netbanking.aubank.in", "aubank.in"],
    )
    parsed = parse_x509_certificate(
        der, tls_version="TLSv1.3", cipher_suite="TLS_AES_256_GCM_SHA384"
    )
    assert parsed["subject_org"] == "AU Small Finance Bank Limited"
    assert "aubank.in" in parsed["sans"]
    assert parsed["is_expired"] is False
    assert parsed["days_to_expiry"] >= 85


def test_attribution_engine_scores_signals_and_flags_shadow_assets() -> None:
    brand_hash = compute_favicon_mmh3(b"au-bank-brand-icon-v1")

    primary_obs = HostObservation(
        hostname="aubank.in",
        discovery_sources=["ct_logs", "passive_dns", "http_tls"],
        ct_records=[CTCertificateRecord(sans=["aubank.in", "netbanking.aubank.in"])],
        dns=DNSRecordBundle(
            hostname="aubank.in",
            a_records=["203.112.144.20"],
            asn="AS134821 (AU Small Finance Bank DC)",
            cdn_waf="Akamai",
        ),
        http_tls=HTTPTLSMetadata(
            hostname="aubank.in",
            http_status=200,
            page_title="AU Small Finance Bank",
            favicon_hash=brand_hash,
            tls_metadata={
                "subject_org": "AU Small Finance Bank Limited",
                "sans": ["aubank.in", "netbanking.aubank.in"],
            },
        ),
    )

    shadow_portal_obs = HostObservation(
        hostname="uat-cards.aubank.in",
        discovery_sources=["ct_logs", "passive_dns", "http_tls"],
        ct_records=[CTCertificateRecord(sans=["uat-cards.aubank.in", "aubank.in"])],
        dns=DNSRecordBundle(
            hostname="uat-cards.aubank.in",
            a_records=["203.112.144.87"],  # Same /24 subnet as primary!
            asn="AS134821 (AU Small Finance Bank DC)",
            cloud_provider="AWS",
        ),
        http_tls=HTTPTLSMetadata(
            hostname="uat-cards.aubank.in",
            http_status=200,
            page_title="AU Credit Cards UAT Login",
            favicon_hash=brand_hash,  # Identical brand favicon hash!
            tls_metadata={
                "subject_org": "AU Small Finance Bank Limited",
                "sans": ["uat-cards.aubank.in", "aubank.in"],
            },
        ),
    )

    shadow_bucket_obs = HostObservation(
        hostname="au-statements-staging.aubank.in",
        discovery_sources=["ct_logs", "passive_dns"],
        ct_records=[CTCertificateRecord(sans=["au-statements-staging.aubank.in"])],
        dns=DNSRecordBundle(
            hostname="au-statements-staging.aubank.in",
            a_records=["52.219.156.42"],
            cname_records=["au-statements-staging.s3.ap-south-1.amazonaws.com"],
            cloud_provider="AWS",
            asn="AS16509 (Amazon.com, Inc.)",
        ),
    )

    engine = AttributionEngine(
        org_name="AU Small Finance Bank",
        primary_domains=["aubank.in"],
        allowed_scope=["aubank.in", "*.aubank.in"],
        known_inventory=["aubank.in"],  # Only root domain is in CMDB
        expected_tls_orgs=["AU Small Finance Bank Limited"],
    )

    results = {r.hostname: r for r in engine.attribute_batch([primary_obs, shadow_portal_obs, shadow_bucket_obs])}

    # Primary asset: known inventory, high confidence
    root = results["aubank.in"]
    assert root.is_shadow is False
    assert root.asset_type == "domain"
    assert root.attribution_confidence >= 0.90
    assert "summary" in root.evidence_json
    assert root.evidence_json["shadow_assessment"]["matched_cmdb_entry"] == "aubank.in"

    # Shadow portal: not in CMDB, corroborated by all 5 signals
    portal = results["uat-cards.aubank.in"]
    assert portal.is_shadow is True
    assert portal.asset_type == "portal"
    assert portal.attribution_confidence >= 0.95
    matched_names = {s["signal"] for s in portal.evidence_json["matched_signals"]}
    assert {
        "domain_ownership",
        "tls_org_match",
        "san_overlap",
        "asn_ip_cluster",
        "favicon_hash_match",
    }.issubset(matched_names)

    # Shadow S3 bucket: classified as bucket & flagged as shadow
    bucket = results["au-statements-staging.aubank.in"]
    assert bucket.is_shadow is True
    assert bucket.asset_type == "bucket"
    assert bucket.cloud_provider == "AWS"
    assert bucket.attribution_confidence >= 0.40
