"""
Certificate Transparency (CT) Passive Collector.

Queries public crt.sh logs to discover subdomains, Subject Alternative Names (SANs),
and historical SSL/TLS certificates without touching target infrastructure.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Set

import httpx

from app.core.guardrails import PassiveGuardrail, normalize_target
from app.services.discovery.types import CTCertificateRecord, CTDiscoveryResult

logger = logging.getLogger(__name__)


class CTCollector:
    """Passive Certificate Transparency log collector backed by crt.sh."""

    def __init__(
        self,
        guardrail: PassiveGuardrail,
        *,
        base_url: str = "https://crt.sh",
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.guardrail = guardrail
        self.base_url = base_url.rstrip("/")
        self._injected_client = http_client

    async def collect(self, seed_domain: str) -> CTDiscoveryResult:
        """
        Query crt.sh for certificates matching `%.{seed_domain}` and extract
        allowlisted hostnames, SANs, and historical certificate metadata.
        """
        normalized_domain = await self.guardrail.prepare_outbound(
            seed_domain,
            rate_key="crt.sh",
            method="GET",
            port=443,
        )

        result = CTDiscoveryResult(seed_domain=normalized_domain)
        url = f"{self.base_url}/"
        params = {"q": f"%.{normalized_domain}", "output": "json"}

        raw_entries: List[Dict[str, Any]] = []
        try:
            if self._injected_client is not None:
                response = await self._injected_client.get(
                    url,
                    params=params,
                    headers=self.guardrail.default_headers,
                    timeout=self.guardrail.ct_timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.guardrail.ct_timeout_seconds,
                    headers=self.guardrail.default_headers,
                    follow_redirects=True,
                ) as client:
                    response = await client.get(url, params=params)

            if response.status_code == 200:
                payload = response.json()
                if isinstance(payload, list):
                    raw_entries = payload
            else:
                msg = f"crt.sh returned HTTP {response.status_code} for {normalized_domain}"
                logger.warning(msg)
                result.warnings.append(msg)
        except Exception as exc:  # noqa: BLE001
            msg = f"crt.sh query failed for {normalized_domain}: {exc}"
            logger.warning(msg)
            result.warnings.append(msg)
            return result

        allowed_hosts: Set[str] = {normalized_domain}
        out_of_scope: Set[str] = set()
        certs_by_host: Dict[str, List[CTCertificateRecord]] = {}

        for entry in raw_entries:
            name_value = str(entry.get("name_value") or "")
            common_name = str(entry.get("common_name") or "").strip().lower() or None
            raw_names = [line.strip() for line in name_value.splitlines() if line.strip()]
            if common_name and common_name not in raw_names:
                raw_names.append(common_name)

            cleaned_sans: List[str] = []
            for raw_name in raw_names:
                # Skip email addresses or malformed SAN entries
                if "@" in raw_name or " " in raw_name:
                    continue
                try:
                    host = normalize_target(raw_name)
                except Exception:  # noqa: BLE001
                    continue
                if host not in cleaned_sans:
                    cleaned_sans.append(host)

            cert_record = CTCertificateRecord(
                cert_id=str(entry.get("id")) if entry.get("id") is not None else None,
                common_name=common_name,
                issuer_name=str(entry.get("issuer_name") or "") or None,
                not_before=str(entry.get("not_before") or "") or None,
                not_after=str(entry.get("not_after") or "") or None,
                serial_number=str(entry.get("serial_number") or "") or None,
                sans=cleaned_sans,
            )

            for host in cleaned_sans:
                ok, norm_or_reason = self.guardrail.allowlist.is_allowed(host)
                if ok:
                    allowed_hosts.add(norm_or_reason)
                    host_certs = certs_by_host.setdefault(norm_or_reason, [])
                    # Keep up to 10 most recent unique cert records per host
                    if len(host_certs) < 10:
                        host_certs.append(cert_record)
                else:
                    out_of_scope.add(host)

        # Cap total hostnames per scan to remain polite and bounded
        sorted_hosts = sorted(allowed_hosts)[: self.guardrail.max_hosts_per_scan]
        result.discovered_hostnames = sorted_hosts
        result.certificates_by_host = {
            h: certs_by_host.get(h, []) for h in sorted_hosts
        }
        result.out_of_scope_sans = sorted(out_of_scope)[:50]
        return result
