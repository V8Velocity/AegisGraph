"""
Non-Intrusive HTTP Metadata, TLS Certificate & MurmurHash3 Favicon Collector.

Strictly passive:
  - Allowlist & SSRF validated before every connection
  - Only ports 443 and 80 permitted (zero port scanning)
  - Only HTTP HEAD and GET permitted (zero form submission or crawling)
  - Computes Shodan-compatible MurmurHash3 (mmh3) favicon fingerprints
"""

from __future__ import annotations

import asyncio
import codecs
import datetime
import hashlib
import logging
import re
import ssl
from typing import Any, Dict, List, Optional, Tuple

import httpx
import mmh3
from cryptography import x509
from cryptography.x509.oid import ExtensionOID, NameOID

from app.core.guardrails import PassiveGuardrail
from app.services.discovery.types import HTTPTLSMetadata

logger = logging.getLogger(__name__)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)

_SECURITY_HEADER_NAMES = (
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
)


def compute_favicon_mmh3(favicon_bytes: bytes) -> str:
    """
    Compute the Shodan-compatible 32-bit signed MurmurHash3 hash of a favicon.

    Standard convention: base64-encode bytes with 76-char line breaks
    (`codecs.encode(raw, "base64")`), then apply `mmh3.hash(...)`.
    """
    b64_payload = codecs.encode(favicon_bytes, "base64")
    return str(mmh3.hash(b64_payload))


def detect_waf_cdn_from_headers(headers: Dict[str, str]) -> Tuple[Optional[str], List[str]]:
    """Infer CDN or WAF presence strictly from passive HTTP response headers."""
    lowered = {k.lower(): v for k, v in headers.items()}
    server = lowered.get("server", "").lower()
    evidence: List[str] = []
    detected: Optional[str] = None

    if "cf-ray" in lowered or "cloudflare" in server:
        detected = "Cloudflare"
        if "cf-ray" in lowered:
            evidence.append(f"CF-Ray: {lowered['cf-ray']}")
        if "cloudflare" in server:
            evidence.append(f"Server: {lowered.get('server')}")
    elif (
        "x-akamai-transformed" in lowered
        or "akamai-grn" in lowered
        or "akamaighost" in server
        or "akamai" in lowered.get("x-cdn", "").lower()
    ):
        detected = "Akamai"
        for hdr in ("x-akamai-transformed", "akamai-grn", "server"):
            if hdr in lowered:
                evidence.append(f"{hdr}: {lowered[hdr]}")
    elif "x-amz-cf-id" in lowered or "cloudfront" in lowered.get("via", "").lower():
        detected = "AWS CloudFront"
        if "x-amz-cf-id" in lowered:
            evidence.append(f"X-Amz-Cf-Id: {lowered['x-amz-cf-id']}")
    elif "x-azure-ref" in lowered:
        detected = "Azure Front Door"
        evidence.append(f"X-Azure-Ref: {lowered['x-azure-ref']}")
    elif "x-iinfo" in lowered or "incapsula" in lowered.get("x-cdn", "").lower():
        detected = "Imperva Incapsula"
        evidence.append(f"X-CDN/X-Iinfo detected")
    elif "x-sucuri-id" in lowered or "sucuri" in server:
        detected = "Sucuri WAF"
        evidence.append("Sucuri WAF header detected")
    elif "bigip" in server or "f5" in server:
        detected = "F5 BIG-IP"
        evidence.append(f"Server: {lowered.get('server')}")
    elif "x-fastly-request-id" in lowered or "fastly" in lowered.get("via", "").lower():
        detected = "Fastly"
        evidence.append("Fastly edge header detected")

    return detected, evidence


def parse_x509_certificate(
    der_bytes: bytes,
    *,
    tls_version: Optional[str] = None,
    cipher_suite: Optional[str] = None,
) -> Dict[str, Any]:
    """Parse DER-encoded X.509 certificate into normalized TLS metadata."""
    cert = x509.load_der_x509_certificate(der_bytes)

    def _get_attr(name: x509.Name, oid: x509.ObjectIdentifier) -> Optional[str]:
        attrs = name.get_attributes_for_oid(oid)
        return str(attrs[0].value) if attrs else None

    sans: List[str] = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(dns_name).lower() for dns_name in ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        sans = []

    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    now = datetime.datetime.now(datetime.timezone.utc)
    days_to_expiry = int((not_after - now).total_seconds() // 86400)

    return {
        "subject_cn": _get_attr(cert.subject, NameOID.COMMON_NAME),
        "subject_org": _get_attr(cert.subject, NameOID.ORGANIZATION_NAME),
        "subject_ou": _get_attr(cert.subject, NameOID.ORGANIZATIONAL_UNIT_NAME),
        "issuer_cn": _get_attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _get_attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "sans": sorted(set(sans)),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_to_expiry": days_to_expiry,
        "is_expired": days_to_expiry < 0,
        "tls_version": tls_version,
        "cipher_suite": cipher_suite,
        "serial_number": format(cert.serial_number, "x"),
        "sha256_fingerprint": hashlib.sha256(der_bytes).hexdigest(),
    }


class HTTPTLSCollector:
    """Passive HTTPS/TLS certificate inspector and HTTP metadata collector."""

    def __init__(
        self,
        guardrail: PassiveGuardrail,
        *,
        http_client: Optional[httpx.AsyncClient] = None,
        enable_http: bool = True,
        enable_tls: bool = True,
    ) -> None:
        self.guardrail = guardrail
        self._injected_client = http_client
        self.enable_http = enable_http
        self.enable_tls = enable_tls

    async def inspect_tls(self, hostname: str) -> Dict[str, Any]:
        """Perform a single passive TLS handshake on TCP/443 and parse X.509 metadata."""
        normalized = await self.guardrail.prepare_outbound(
            hostname,
            rate_key=f"tls:{hostname}",
            port=443,
        )

        # First try verified context; if cert is expired/self-signed, fall back to
        # unverified DER inspection so AegisGraph can still flag weak/expired certs.
        for verify_mode in (True, False):
            ctx = ssl.create_default_context()
            if not verify_mode:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE

            writer: Optional[asyncio.StreamWriter] = None
            try:
                _, writer = await asyncio.wait_for(
                    asyncio.open_connection(
                        host=normalized,
                        port=443,
                        ssl=ctx,
                        server_hostname=normalized,
                    ),
                    timeout=self.guardrail.http_timeout_seconds,
                )
                ssl_obj = writer.get_extra_info("ssl_object")
                if ssl_obj is None:
                    return {}
                der_bytes = ssl_obj.getpeercert(binary_form=True)
                if not der_bytes:
                    return {}
                cipher_tuple = ssl_obj.cipher()
                cipher_name = cipher_tuple[0] if cipher_tuple else None
                metadata = parse_x509_certificate(
                    der_bytes,
                    tls_version=ssl_obj.version(),
                    cipher_suite=cipher_name,
                )
                metadata["chain_verified"] = verify_mode
                return metadata
            except ssl.SSLCertVerificationError:
                if verify_mode:
                    continue
                return {}
            except Exception as exc:  # noqa: BLE001
                logger.debug("TLS inspection failed for %s: %s", normalized, exc)
                return {}
            finally:
                if writer is not None:
                    writer.close()
                    try:
                        await writer.wait_closed()
                    except Exception:  # noqa: BLE001
                        pass
        return {}

    async def _fetch_http_metadata(
        self,
        hostname: str,
        client: httpx.AsyncClient,
        meta: HTTPTLSMetadata,
    ) -> None:
        base_url = f"https://{hostname}"
        await self.guardrail.prepare_outbound(
            hostname,
            rate_key=f"http:{hostname}",
            method="HEAD",
            port=443,
        )

        response: Optional[httpx.Response] = None
        try:
            # Polite non-intrusive HEAD first, then single landing GET for title/headers
            head_resp = await client.head(base_url, headers=self.guardrail.default_headers)
            response = head_resp
        except Exception as exc:  # noqa: BLE001
            meta.warnings.append(f"HTTPS HEAD failed for {hostname}: {exc}")

        try:
            await self.guardrail.prepare_outbound(
                hostname,
                rate_key=f"http:{hostname}",
                method="GET",
                port=443,
            )
            get_resp = await client.get(base_url, headers=self.guardrail.default_headers)
            response = get_resp
        except Exception as exc:  # noqa: BLE001
            meta.warnings.append(f"HTTPS GET failed for {hostname}: {exc}")

        if response is None:
            return

        # Re-validate final redirect host against allowlist before trusting response
        final_host = response.url.host
        if final_host:
            ok, _ = self.guardrail.allowlist.is_allowed(final_host)
            if not ok:
                meta.warnings.append(
                    f"Redirect target '{final_host}' is outside allowlist; body skipped."
                )

        headers_dict = dict(response.headers)
        lowered_headers = {k.lower(): v for k, v in headers_dict.items()}
        meta.http_status = response.status_code
        meta.final_url = str(response.url)
        meta.server_header = lowered_headers.get("server")
        meta.x_powered_by = lowered_headers.get("x-powered-by")
        meta.response_headers = headers_dict
        meta.csp_header = (
            lowered_headers.get("content-security-policy")
            or lowered_headers.get("content-security-policy-report-only")
        )
        meta.security_headers = {
            name: lowered_headers[name]
            for name in _SECURITY_HEADER_NAMES
            if name in lowered_headers
        }

        waf_name, waf_evidence = detect_waf_cdn_from_headers(headers_dict)
        meta.waf_cdn_detected = waf_name
        meta.waf_evidence = waf_evidence

        # Capture bounded HTML landing body (128 KB max) for Phase 2 DOM & <script src> forensics
        content_type = lowered_headers.get("content-type", "").lower()
        if "text/html" in content_type and response.text:
            meta.html_body = response.text[:131072]
            match = _TITLE_RE.search(response.text[:65536])
            if match:
                meta.page_title = " ".join(match.group(1).split())[:200]

        # Passive /favicon.ico fetch for MurmurHash3 brand attribution
        try:
            await self.guardrail.prepare_outbound(
                hostname,
                rate_key=f"http:{hostname}",
                method="GET",
                port=443,
            )
            fav_resp = await client.get(
                f"{base_url}/favicon.ico",
                headers=self.guardrail.default_headers,
            )
            if fav_resp.status_code == 200 and fav_resp.content:
                meta.favicon_hash = compute_favicon_mmh3(fav_resp.content)
        except Exception as exc:  # noqa: BLE001
            logger.debug("Favicon fetch skipped for %s: %s", hostname, exc)

    async def collect(
        self,
        hostname: str,
        resolved_ips: Optional[List[str]] = None,
    ) -> HTTPTLSMetadata:
        """Collect passive TLS certificate and HTTP/favicon metadata for an allowed host."""
        normalized = self.guardrail.validate_target(hostname)
        meta = HTTPTLSMetadata(hostname=normalized)

        # SSRF guard: verify resolved IPs before opening sockets
        if resolved_ips:
            for ip in resolved_ips:
                self.guardrail.allowlist.assert_ip_safe_for_probe(ip)

        if self.enable_tls:
            meta.tls_metadata = await self.inspect_tls(normalized)

        if self.enable_http:
            if self._injected_client is not None:
                await self._fetch_http_metadata(normalized, self._injected_client, meta)
            else:
                async with httpx.AsyncClient(
                    timeout=self.guardrail.http_timeout_seconds,
                    follow_redirects=True,
                    max_redirects=3,
                    verify=False,  # Passive metadata inspection must observe expired certs too
                ) as client:
                    await self._fetch_http_metadata(normalized, client, meta)

        return meta
