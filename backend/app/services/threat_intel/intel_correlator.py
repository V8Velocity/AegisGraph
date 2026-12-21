"""
Lawful Threat Intelligence, Dark-Web/Leak Lead & Vendor/OSS Advisory Correlator
(Phase 7 — AU Bank Roadmap Workstreams D, E, and F).

STRICT BANKING SAFETY & LEGAL GOVERNANCE:
  1. Uses strictly lawful, public, and simulated/authorized data sources ONLY.
     Never scrapes criminal forums, never purchases or accesses stolen data.
  2. NEVER stores raw credentials, passwords, OTPs, API keys, or unmasked PII.
     All excerpt text passes through `redact_sensitive_excerpt()` before storage.
  3. Every newly ingested dark-web, leak, IOC, or advisory lead defaults strictly
     to `verification_status = "UNCORROBORATED_LEAD"` with mandatory `source_name`,
     `source_reliability`, `observed_at`, `confidence_score`, and redacted
     `safe_excerpt` until an analyst explicitly confirms or dismisses it.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.guardrails import ScanMode
from app.models.asset import Asset
from app.models.organization import Organization
from app.models.oss_component import LicenseRisk, OSSComponent, OSSEcosystem
from app.models.technology import Technology
from app.models.third_party import ThirdParty
from app.models.threat_intel import (
    SourceReliability,
    ThreatIntelCategory,
    ThreatIntelLead,
    ThreatIntelSeverity,
    VerificationStatus,
)
from app.models.vulnerability import Vulnerability

# ---------------------------------------------------------------------------
# Strict PII / Credential Redaction Guardrail
# ---------------------------------------------------------------------------

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,3})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_SECRET_TOKEN_RE = re.compile(
    r"\b(sk_(?:live|test)_[A-Za-z0-9]{4,}|ghp_[A-Za-z0-9]{8,}|AIza[A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._-]{12,})\b"
)
_PASSWORD_KV_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|otp|pin|secret|api_key|apikey)\s*[:=]\s*['\"]?([^\s,'\";\}]+)['\"]?"
)


def _mask_token(match: re.Match[str]) -> str:
    raw = match.group(1)
    if raw.lower().startswith("bearer "):
        tail = raw[-4:] if len(raw) > 12 else "****"
        return f"Bearer ****{tail}"
    if raw.startswith(("sk_test_", "sk_live_")):
        prefix = raw[:8]
        tail = raw[-4:] if len(raw) > 12 else ""
        return f"{prefix}****{tail}"
    prefix = raw[:4]
    tail = raw[-4:] if len(raw) > 8 else ""
    return f"{prefix}****{tail}"


def redact_sensitive_excerpt(text: str) -> str:
    """
    Deterministically mask emails, tokens, passwords, and secrets so raw
    credentials or unmasked PII can NEVER be stored in `safe_excerpt`.
    """
    if not text:
        return ""
    masked = _PASSWORD_KV_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", text)
    masked = _SECRET_TOKEN_RE.sub(_mask_token, masked)
    masked = _EMAIL_RE.sub(lambda m: f"{m.group(1)}***@{m.group(2)}", masked)
    return masked


# ---------------------------------------------------------------------------
# Curated Lawful OSS Package, Version & License Intelligence Catalog
# ---------------------------------------------------------------------------

OSS_PACKAGE_CATALOG: Dict[str, Dict[str, Any]] = {
    "jquery": {
        "ecosystem": OSSEcosystem.CDN_JS.value,
        "license_type": "MIT",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (3, 7, 0),
        "known_cves": ["CVE-2020-11022", "CVE-2020-11023"],
    },
    "lodash": {
        "ecosystem": OSSEcosystem.NPM.value,
        "license_type": "MIT",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (4, 17, 21),
        "known_cves": ["CVE-2020-8203", "CVE-2021-23337"],
    },
    "bootstrap": {
        "ecosystem": OSSEcosystem.CDN_JS.value,
        "license_type": "MIT",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (5, 3, 0),
        "known_cves": ["CVE-2024-6531"],
    },
    "moment": {
        "ecosystem": OSSEcosystem.CDN_JS.value,
        "license_type": "MIT",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (2, 29, 4),
        "known_cves": ["CVE-2022-24785", "CVE-2022-31129"],
    },
    "react": {
        "ecosystem": OSSEcosystem.NPM.value,
        "license_type": "MIT",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (18, 3, 0),
        "known_cves": [],
    },
    "nginx": {
        "ecosystem": OSSEcosystem.SERVER_LIB.value,
        "license_type": "BSD-2-Clause",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (1, 26, 0),
        "known_cves": ["CVE-2023-44487"],
    },
    "apache http server": {
        "ecosystem": OSSEcosystem.SERVER_LIB.value,
        "license_type": "Apache-2.0",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (2, 4, 62),
        "known_cves": ["CVE-2023-25690"],
    },
    "openssl": {
        "ecosystem": OSSEcosystem.SERVER_LIB.value,
        "license_type": "Apache-2.0",
        "license_risk": LicenseRisk.LOW.value,
        "min_safe_version": (3, 0, 14),
        "known_cves": [],
    },
    "php": {
        "ecosystem": OSSEcosystem.SERVER_LIB.value,
        "license_type": "PHP-3.01",
        "license_risk": LicenseRisk.MEDIUM.value,
        "min_safe_version": (8, 2, 0),
        "known_cves": ["CVE-2023-3824"],
    },
}

_SCRIPT_PKG_RE = re.compile(
    r"(?i)(jquery|lodash|bootstrap|moment|react|angular|vue|axios|chart\.js)[@/-](\d+\.\d+(?:\.\d+)?)"
)


def _parse_semver(ver: Optional[str]) -> Optional[Tuple[int, int, int]]:
    if not ver:
        return None
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", ver)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def _is_version_outdated(version: Optional[str], min_safe: Tuple[int, int, int]) -> bool:
    parsed = _parse_semver(version)
    if parsed is None:
        return False
    return parsed < min_safe


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class ThreatIntelCorrelator:
    """
    Correlates discovered assets, technologies, scripts, and 3rd/4th-party vendors
    against lawful threat-intel, vendor advisory, and OSS license/supply-chain rules.
    """

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def correlate_and_persist(
        self,
        *,
        org: Organization,
        mode: ScanMode,
        assets: Sequence[Asset],
        third_parties: Sequence[ThirdParty],
        technologies: Sequence[Technology],
        vulnerabilities: Sequence[Vulnerability],
    ) -> Dict[str, int]:
        """
        Execute Workstreams D, E, and F correlation and upsert normalized records
        idempotently into `oss_components` and `threat_intel_leads`.
        """
        now = _utcnow()
        asset_by_id = {a.id: a for a in assets}
        asset_by_host = {a.hostname.lower(): a for a in assets}
        vendor_by_domain = {v.domain.lower(): v for v in third_parties}
        vendor_by_name = {v.vendor_name.lower(): v for v in third_parties}

        # Map observed CVEs per (asset_id, tech_product_lower)
        vulns_by_asset_tech: Dict[Tuple[str, str], List[str]] = {}
        tech_by_id = {t.id: t for t in technologies}
        for vuln in vulnerabilities:
            t = tech_by_id.get(vuln.technology_id)
            if t:
                key = (vuln.asset_id, t.product_name.strip().lower())
                vulns_by_asset_tech.setdefault(key, [])
                if vuln.cve_id not in vulns_by_asset_tech[key]:
                    vulns_by_asset_tech[key].append(vuln.cve_id)

        # ------------------------------------------------------------------
        # 1. Extract OSS Components from Technologies & Passive Script Tags
        # ------------------------------------------------------------------
        oss_candidates: List[Dict[str, Any]] = []
        seen_oss_keys: set[Tuple[str, str, str]] = set()

        def _add_oss_candidate(item: Dict[str, Any]) -> None:
            key = (item["asset_id"], item["package_name"].lower(), item["ecosystem"])
            if key not in seen_oss_keys:
                seen_oss_keys.add(key)
                oss_candidates.append(item)

        for tech in technologies:
            prod_lower = tech.product_name.strip().lower()
            meta = OSS_PACKAGE_CATALOG.get(prod_lower)
            if not meta:
                continue
            asset = asset_by_id.get(tech.asset_id)
            if asset is None:
                continue
            linked_cves = list(vulns_by_asset_tech.get((asset.id, prod_lower), []))
            outdated = _is_version_outdated(tech.raw_version, meta["min_safe_version"])
            if outdated and not linked_cves and meta.get("known_cves"):
                linked_cves = list(meta["known_cves"])
            _add_oss_candidate(
                {
                    "asset_id": asset.id,
                    "package_name": tech.product_name.strip().lower(),
                    "version": tech.raw_version,
                    "ecosystem": meta["ecosystem"],
                    "license_type": meta["license_type"],
                    "license_risk": meta["license_risk"],
                    "is_outdated": outdated,
                    "is_malicious_flagged": False,
                    "linked_cves_json": linked_cves,
                    "evidence_json": {
                        "detection_method": "passive_technology_fingerprint",
                        "hostname": asset.hostname,
                        "normalized_cpe": tech.normalized_cpe,
                        "source_evidence": tech.evidence_json,
                        "min_recommended_version": ".".join(str(x) for x in meta["min_safe_version"]),
                    },
                }
            )

        # Parse script URLs stored in asset HTTP evidence for CDN-JS/npm packages
        for asset in assets:
            http_ev = (asset.evidence_json or {}).get("http_evidence") or {}
            script_srcs = list(http_ev.get("script_srcs") or [])
            for src in script_srcs:
                m = _SCRIPT_PKG_RE.search(str(src))
                if not m:
                    continue
                pkg = m.group(1).lower()
                ver = m.group(2)
                meta = OSS_PACKAGE_CATALOG.get(pkg)
                if not meta:
                    continue
                outdated = _is_version_outdated(ver, meta["min_safe_version"])
                _add_oss_candidate(
                    {
                        "asset_id": asset.id,
                        "package_name": pkg,
                        "version": ver,
                        "ecosystem": meta["ecosystem"],
                        "license_type": meta["license_type"],
                        "license_risk": meta["license_risk"],
                        "is_outdated": outdated,
                        "is_malicious_flagged": False,
                        "linked_cves_json": list(meta["known_cves"]) if outdated else [],
                        "evidence_json": {
                            "detection_method": "passive_script_src_parse",
                            "hostname": asset.hostname,
                            "script_url": str(src),
                            "min_recommended_version": ".".join(
                                str(x) for x in meta["min_safe_version"]
                            ),
                        },
                    }
                )

        # ------------------------------------------------------------------
        # 2. Enrich Realistic Fictionalized Sandbox OSS & Threat Intel Leads
        # ------------------------------------------------------------------
        is_sandbox = any(
            "sandbox.local" in d.lower() or "demo-bank" in d.lower()
            for d in (org.primary_domains or [])
        )
        lead_candidates: List[Dict[str, Any]] = []

        if mode == ScanMode.SNAPSHOT_REPLAY and is_sandbox:
            self._append_banking_sandbox_oss_and_leads(
                now=now,
                asset_by_host=asset_by_host,
                vendor_by_domain=vendor_by_domain,
                vendor_by_name=vendor_by_name,
                add_oss=_add_oss_candidate,
                lead_candidates=lead_candidates,
            )
        else:
            # In live_passive or generic orgs, correlate lawful passive vendor/OSS signals ONLY
            self._append_generic_passive_leads(
                now=now,
                assets=assets,
                third_parties=third_parties,
                oss_candidates=oss_candidates,
                asset_by_id=asset_by_id,
                lead_candidates=lead_candidates,
            )

        # ------------------------------------------------------------------
        # 3. Idempotent Upsert: oss_components
        # ------------------------------------------------------------------
        oss_upserted = 0
        for comp in oss_candidates:
            stmt = select(OSSComponent).where(
                OSSComponent.org_id == org.id,
                OSSComponent.asset_id == comp["asset_id"],
                OSSComponent.package_name == comp["package_name"],
                OSSComponent.ecosystem == comp["ecosystem"],
            )
            existing = (await self.db.execute(stmt)).scalar_one_or_none()
            if existing is None:
                self.db.add(
                    OSSComponent(
                        org_id=org.id,
                        asset_id=comp["asset_id"],
                        package_name=comp["package_name"],
                        version=comp["version"],
                        ecosystem=comp["ecosystem"],
                        license_type=comp["license_type"],
                        license_risk=comp["license_risk"],
                        is_outdated=comp["is_outdated"],
                        is_malicious_flagged=comp["is_malicious_flagged"],
                        linked_cves_json=comp["linked_cves_json"],
                        evidence_json=comp["evidence_json"],
                        first_seen=now,
                        last_seen=now,
                    )
                )
            else:
                existing.version = comp["version"]
                existing.license_type = comp["license_type"]
                existing.license_risk = comp["license_risk"]
                existing.is_outdated = comp["is_outdated"]
                existing.is_malicious_flagged = comp["is_malicious_flagged"]
                existing.linked_cves_json = comp["linked_cves_json"]
                existing.evidence_json = comp["evidence_json"]
                existing.last_seen = now
            oss_upserted += 1

        # ------------------------------------------------------------------
        # 4. Idempotent Upsert: threat_intel_leads
        #    - Every NEW lead strictly defaults to UNCORROBORATED_LEAD
        #    - Existing analyst confirmation/dismissal decisions are preserved
        #    - Every safe_excerpt is passed through redact_sensitive_excerpt()
        # ------------------------------------------------------------------
        leads_upserted = 0
        seen_lead_keys: set[Tuple[str, str, str]] = set()
        for lead in lead_candidates:
            lead_key = (lead["category"], lead["indicator_value"], lead["source_name"])
            if lead_key in seen_lead_keys:
                continue
            seen_lead_keys.add(lead_key)
            safe_excerpt = redact_sensitive_excerpt(lead.get("safe_excerpt", ""))
            stmt = select(ThreatIntelLead).where(
                ThreatIntelLead.org_id == org.id,
                ThreatIntelLead.category == lead["category"],
                ThreatIntelLead.indicator_value == lead["indicator_value"],
                ThreatIntelLead.source_name == lead["source_name"],
            )
            existing_lead = (await self.db.execute(stmt)).scalar_one_or_none()
            if existing_lead is None:
                self.db.add(
                    ThreatIntelLead(
                        org_id=org.id,
                        asset_id=lead.get("asset_id"),
                        vendor_id=lead.get("vendor_id"),
                        category=lead["category"],
                        indicator_value=lead["indicator_value"],
                        title=lead["title"],
                        severity=lead["severity"],
                        # Strict governance guardrail: all newly ingested leads are uncorroborated
                        verification_status=VerificationStatus.UNCORROBORATED_LEAD.value,
                        source_name=lead["source_name"],
                        source_reliability=lead["source_reliability"],
                        observed_at=lead.get("observed_at", now),
                        confidence_score=round(float(lead["confidence_score"]), 4),
                        safe_excerpt=safe_excerpt,
                        evidence_json=lead.get("evidence_json") or {},
                        recommended_action=lead.get("recommended_action", ""),
                        created_at=now,
                        updated_at=now,
                    )
                )
            else:
                existing_lead.asset_id = lead.get("asset_id")
                existing_lead.vendor_id = lead.get("vendor_id")
                existing_lead.title = lead["title"]
                existing_lead.severity = lead["severity"]
                existing_lead.source_reliability = lead["source_reliability"]
                existing_lead.observed_at = lead.get("observed_at", now)
                existing_lead.confidence_score = round(float(lead["confidence_score"]), 4)
                existing_lead.safe_excerpt = safe_excerpt
                existing_lead.evidence_json = lead.get("evidence_json") or {}
                existing_lead.recommended_action = lead.get("recommended_action", "")
                existing_lead.updated_at = now
            leads_upserted += 1

        await self.db.flush()
        return {
            "oss_components_count": oss_upserted,
            "threat_intel_leads_count": leads_upserted,
        }

    def _append_banking_sandbox_oss_and_leads(
        self,
        *,
        now: datetime,
        asset_by_host: Dict[str, Asset],
        vendor_by_domain: Dict[str, ThirdParty],
        vendor_by_name: Dict[str, ThirdParty],
        add_oss: Any,
        lead_candidates: List[Dict[str, Any]],
    ) -> None:
        """
        Seed realistic, strictly fictionalized lawful OSS dependencies and
        Workstream D/E/F threat-intelligence leads for `demo-bank.sandbox.local`.
        """
        netbanking = asset_by_host.get("netbanking.demo-bank.sandbox.local")
        loans = asset_by_host.get("loans-apply.demo-bank.sandbox.local")
        uat_cards = asset_by_host.get("uat-cards.demo-bank.sandbox.local")
        dev_onboard = asset_by_host.get("dev-onboarding.demo-bank.sandbox.local")
        festive = asset_by_host.get("festive-offers.demo-bank.sandbox.local")
        diwali = asset_by_host.get("legacy-diwali-campaign.demo-bank.sandbox.local")
        fallback_asset = uat_cards or loans or netbanking or next(iter(asset_by_host.values()), None)

        freshchat = vendor_by_domain.get("wchat.freshchat.com") or vendor_by_name.get(
            "freshworks freshchat"
        )
        cdnjs = vendor_by_domain.get("cdnjs.cloudflare.com")
        fastly_edge = vendor_by_domain.get("edge-cdn.analytics-vendor.net")

        # --- Realistic OSS & License Components (Workstream D) ---
        if festive or fallback_asset:
            target = festive or fallback_asset
            assert target is not None
            add_oss(
                {
                    "asset_id": target.id,
                    "package_name": "jquery",
                    "version": "3.4.1",
                    "ecosystem": OSSEcosystem.CDN_JS.value,
                    "license_type": "MIT",
                    "license_risk": LicenseRisk.LOW.value,
                    "is_outdated": True,
                    "is_malicious_flagged": False,
                    "linked_cves_json": ["CVE-2020-11022", "CVE-2020-11023"],
                    "evidence_json": {
                        "detection_method": "passive_cdn_script_bundle",
                        "hostname": target.hostname,
                        "script_url": "https://cdnjs.cloudflare.com/ajax/libs/jquery/3.4.1/jquery.min.js",
                        "sri_pinned": False,
                        "min_recommended_version": "3.7.1",
                        "note": "Outdated jQuery 3.4.1 loaded from 4th-party CDN without SRI hash.",
                    },
                }
            )

        if loans or fallback_asset:
            target = loans or fallback_asset
            assert target is not None
            add_oss(
                {
                    "asset_id": target.id,
                    "package_name": "lodash",
                    "version": "4.17.15",
                    "ecosystem": OSSEcosystem.NPM.value,
                    "license_type": "MIT",
                    "license_risk": LicenseRisk.LOW.value,
                    "is_outdated": True,
                    "is_malicious_flagged": False,
                    "linked_cves_json": ["CVE-2020-8203", "CVE-2021-23337"],
                    "evidence_json": {
                        "detection_method": "js_bundle_banner_header",
                        "hostname": target.hostname,
                        "bundle_url": f"https://{target.hostname}/static/js/loans-vendor.chunk.js",
                        "banner_excerpt": "/* lodash 4.17.15 (unpinned transitive npm build) */",
                        "min_recommended_version": "4.17.21",
                    },
                }
            )

        if netbanking or fallback_asset:
            target = netbanking or fallback_asset
            assert target is not None
            add_oss(
                {
                    "asset_id": target.id,
                    "package_name": "bank-pdf-statement-viewer",
                    "version": "2.1.0",
                    "ecosystem": OSSEcosystem.NPM.value,
                    "license_type": "GPL-3.0",
                    "license_risk": LicenseRisk.HIGH.value,
                    "is_outdated": True,
                    "is_malicious_flagged": False,
                    "linked_cves_json": [],
                    "evidence_json": {
                        "detection_method": "js_bundle_spdx_header",
                        "hostname": target.hostname,
                        "bundle_url": f"https://{target.hostname}/assets/statement-viewer.min.js",
                        "spdx_header": "// SPDX-License-Identifier: GPL-3.0-only",
                        "compliance_note": "Strong copyleft GPL-3.0 license detected inside proprietary production banking bundle; requires legal/OSS governance review.",
                    },
                }
            )

        if diwali or fallback_asset:
            target = diwali or fallback_asset
            assert target is not None
            add_oss(
                {
                    "asset_id": target.id,
                    "package_name": "promo-carousel-analytics-sdk",
                    "version": "0.9.2",
                    "ecosystem": OSSEcosystem.CDN_JS.value,
                    "license_type": "Unknown",
                    "license_risk": LicenseRisk.HIGH.value,
                    "is_outdated": True,
                    "is_malicious_flagged": True,
                    "linked_cves_json": ["GHSA-demo-9x4q-7p2m"],
                    "evidence_json": {
                        "detection_method": "passive_script_inventory",
                        "hostname": target.hostname,
                        "script_url": "https://edge-cdn.analytics-vendor.net/widgets/promo-carousel-0.9.2.min.js",
                        "advisory_source": "OpenSSF Malicious Packages / OSV Lawful Advisory Feed (Simulated)",
                        "compliance_note": "No valid SPDX license header; package version flagged in simulated OSV typosquatting/hijacked-maintainer advisory.",
                    },
                }
            )

        if uat_cards or dev_onboard or fallback_asset:
            target = uat_cards or dev_onboard or fallback_asset
            assert target is not None
            add_oss(
                {
                    "asset_id": target.id,
                    "package_name": "moment",
                    "version": "2.24.0",
                    "ecosystem": OSSEcosystem.CDN_JS.value,
                    "license_type": "MIT",
                    "license_risk": LicenseRisk.LOW.value,
                    "is_outdated": True,
                    "is_malicious_flagged": False,
                    "linked_cves_json": ["CVE-2022-24785", "CVE-2022-31129"],
                    "evidence_json": {
                        "detection_method": "js_bundle_banner_header",
                        "hostname": target.hostname,
                        "bundle_url": f"https://{target.hostname}/static/js/cards-uat.bundle.js",
                        "min_recommended_version": "2.30.1",
                    },
                }
            )

        # --- Lawful Threat Intelligence, Leak Leads & Advisories (Workstreams D/E/F) ---

        # 1. Public Code Exposure Lead (masked token, zero raw secret)
        if uat_cards or dev_onboard:
            target = uat_cards or dev_onboard
            assert target is not None
            lead_candidates.append(
                {
                    "asset_id": target.id,
                    "vendor_id": None,
                    "category": ThreatIntelCategory.PUBLIC_CODE_EXPOSURE.value,
                    "indicator_value": f"gist.github.com/contractor-demo-snippets/{target.hostname}",
                    "title": f"Public Code Snippet Exposes {target.hostname} Endpoint & Masked Sandbox Token",
                    "severity": ThreatIntelSeverity.CRITICAL.value,
                    "source_name": "Public GitHub Gist / Code Search Monitor (Simulated Lawful Feed)",
                    "source_reliability": SourceReliability.HIGH.value,
                    "observed_at": now - timedelta(hours=3),
                    "confidence_score": 0.91,
                    "safe_excerpt": (
                        f"const UAT_CARDS_API = 'https://{target.hostname}/api/v1/cards/limit-override'; "
                        "headers: { 'X-Sandbox-Key': 'sk_test_****92a1' } // uploaded by external QA contractor"
                    ),
                    "evidence_json": {
                        "source_type": "public_code_repository",
                        "matched_asset": target.hostname,
                        "repo_reference": "gist.github.com/contractor-demo-snippets/cards-qa-smoke.js",
                        "secret_pattern_detected": "sandbox_api_token_masked",
                        "raw_secret_stored": False,
                        "lawful_collection_basis": "Publicly indexed code snippet; token redacted prior to storage.",
                    },
                    "recommended_action": (
                        f"Verify snippet ownership with QA engineering, revoke and rotate any sandbox token "
                        f"matching prefix sk_test_****92a1, request gist takedown, and restrict {target.hostname} behind VPN."
                    ),
                }
            )

        # 2. Lawful Ransomware / Supply-Chain Breach Advisory affecting 3rd-Party Vendor
        if freshchat:
            impacted_portals = list(
                (freshchat.evidence_json or {}).get("impacted_bank_assets") or []
            )
            anchor = (
                asset_by_host.get(impacted_portals[0].lower())
                if impacted_portals
                else netbanking
            )
            lead_candidates.append(
                {
                    "asset_id": anchor.id if anchor else None,
                    "vendor_id": freshchat.id,
                    "category": ThreatIntelCategory.RANSOMWARE_ADVISORY.value,
                    "indicator_value": f"ADV-SC-2026-0418::{freshchat.domain}",
                    "title": f"Lawful Ransomware/Supply-Chain Advisory Targeting Upstream Widget CDN ({freshchat.vendor_name})",
                    "severity": ThreatIntelSeverity.CRITICAL.value,
                    "source_name": "CERT-In / CISA Lawful Breach Advisory Tracker (Simulated Feed)",
                    "source_reliability": SourceReliability.HIGH.value,
                    "observed_at": now - timedelta(hours=5),
                    "confidence_score": 0.84,
                    "safe_excerpt": (
                        f"Public ransomware advisory bulletin cites unverified claim of credential theft "
                        f"affecting a regional widget asset pipeline for {freshchat.domain}. "
                        f"Impacted bank portals loading script without SRI: {', '.join(impacted_portals[:4]) or 'netbanking'}."
                    ),
                    "evidence_json": {
                        "advisory_id": "ADV-SC-2026-0418",
                        "vendor_name": freshchat.vendor_name,
                        "vendor_domain": freshchat.domain,
                        "vendor_tier": freshchat.tier,
                        "impacted_bank_assets": impacted_portals,
                        "missing_sri_observed": True,
                        "lawful_collection_basis": "Public CERT/vendor incident metadata only; no criminal forum scraping.",
                    },
                    "recommended_action": (
                        f"Contact {freshchat.vendor_name} security team to confirm advisory scope, immediately "
                        f"pin SHA-384 SRI hashes on {freshchat.domain} script tags, and restrict CSP script-src."
                    ),
                }
            )

        # 3. Passive IOC Reputation Hit on Direct-Origin UAT IP
        if uat_cards:
            uat_ip = (uat_cards.ip_addresses or ["13.126.88.74"])[0]
            lead_candidates.append(
                {
                    "asset_id": uat_cards.id,
                    "vendor_id": None,
                    "category": ThreatIntelCategory.IOC_REPUTATION.value,
                    "indicator_value": uat_ip,
                    "title": f"Passive IOC Reputation Alert on Direct-Origin UAT IP ({uat_ip})",
                    "severity": ThreatIntelSeverity.HIGH.value,
                    "source_name": "AbuseIPDB / AlienVault OTX Passive Feed (Simulated Snapshot)",
                    "source_reliability": SourceReliability.HIGH.value,
                    "observed_at": now - timedelta(hours=6),
                    "confidence_score": 0.82,
                    "safe_excerpt": (
                        f"Direct-origin IP {uat_ip} ({uat_cards.hostname}) appeared in passive scanner telemetry "
                        "and shared cloud IP reputation lists (abuse confidence 64/100; 18 automated probes in 72h; no WAF fronting host)."
                    ),
                    "evidence_json": {
                        "indicator_type": "ipv4",
                        "ip_address": uat_ip,
                        "hostname": uat_cards.hostname,
                        "environment": uat_cards.environment,
                        "cdn_waf": uat_cards.cdn_waf,
                        "abuse_confidence_score": 64,
                        "passive_reports_72h": 18,
                    },
                    "recommended_action": (
                        f"Move {uat_cards.hostname} ({uat_ip}) off direct public exposure into private VPN/ZTNA "
                        "and inspect WAF/firewall logs for anomalous automated scanning against /api/v1/cards/*."
                    ),
                }
            )

        # 4. Lawful Dark-Web / Paste-Site Credential Mention Lead (STRICTLY MASKED, ZERO RAW PASSWORDS)
        lead_candidates.append(
            {
                "asset_id": netbanking.id if netbanking else (fallback_asset.id if fallback_asset else None),
                "vendor_id": None,
                "category": ThreatIntelCategory.LAWFUL_LEAK_MENTION.value,
                "indicator_value": "ops-***@demo-bank.sandbox.local",
                "title": "Lawful Breach-Metadata Mention of Masked Sandbox Domain Pattern (ops-***@demo-bank.sandbox.local)",
                "severity": ThreatIntelSeverity.HIGH.value,
                "source_name": "Lawful Breach-Notification Metadata Aggregator (Simulated Demo)",
                "source_reliability": SourceReliability.MEDIUM.value,
                "observed_at": now - timedelta(hours=9),
                "confidence_score": 0.68,
                "safe_excerpt": (
                    "Lawful third-party breach notification index flagged 2 masked email patterns "
                    "(ops-***@demo-bank.sandbox.local, qa-***@demo-bank.sandbox.local) associated with an external "
                    "SaaS webinar dataset. Raw credentials/passwords are NOT collected or stored."
                ),
                "evidence_json": {
                    "masked_patterns": [
                        "ops-***@demo-bank.sandbox.local",
                        "qa-***@demo-bank.sandbox.local",
                    ],
                    "mention_count": 2,
                    "raw_credentials_stored": False,
                    "pii_redacted": True,
                    "governance_notice": "Treated strictly as UNCORROBORATED_LEAD until SOC/IAM verifies active account impact.",
                },
                "recommended_action": (
                    "Corroborate masked email handles with IAM/SOC, verify MFA/SSO enforcement on privileged "
                    "admin & UAT portals, and force precautionary password reset if active accounts match."
                ),
            }
        )

        # 5. Vendor Security Advisory on 4th-Party Transitive CDN / Outbound Script Host
        if fastly_edge or cdnjs:
            v = fastly_edge or cdnjs
            assert v is not None
            impacted = list((v.evidence_json or {}).get("impacted_bank_assets") or [])
            lead_candidates.append(
                {
                    "asset_id": diwali.id if diwali else (festive.id if festive else None),
                    "vendor_id": v.id,
                    "category": ThreatIntelCategory.VENDOR_ADVISORY.value,
                    "indicator_value": f"VSA-2026-119::{v.domain}",
                    "title": f"4th-Party Script Host Advisory & Outbound Reputation Notice ({v.domain})",
                    "severity": ThreatIntelSeverity.HIGH.value,
                    "source_name": "Public Vendor Security Bulletin & Passive DNS Feed (Simulated)",
                    "source_reliability": SourceReliability.MEDIUM.value,
                    "observed_at": now - timedelta(hours=11),
                    "confidence_score": 0.79,
                    "safe_excerpt": (
                        f"4th-party script CDN {v.domain} ({v.vendor_name}) flagged in vendor security bulletin "
                        f"for unpinned mutable script paths loaded across {len(impacted)} bank asset(s)."
                    ),
                    "evidence_json": {
                        "advisory_id": "VSA-2026-119",
                        "vendor_name": v.vendor_name,
                        "vendor_domain": v.domain,
                        "tier": v.tier,
                        "impacted_bank_assets": impacted,
                    },
                    "recommended_action": (
                        f"Audit all scripts fetched from {v.domain}, enforce immutable versioned URLs with "
                        "SRI integrity hashes, or self-host static assets on bank-controlled CDN."
                    ),
                }
            )

        # 6. OSS Supply-Chain & Copyleft/Malicious Package Risk Lead
        if diwali or loans or netbanking:
            target = diwali or netbanking or loans
            assert target is not None
            lead_candidates.append(
                {
                    "asset_id": target.id,
                    "vendor_id": fastly_edge.id if fastly_edge else None,
                    "category": ThreatIntelCategory.OSS_SUPPLY_RISK.value,
                    "indicator_value": "promo-carousel-analytics-sdk@0.9.2",
                    "title": "OSS Supply-Chain Advisory: Malicious-Flagged / Unknown-License Client Package (promo-carousel-analytics-sdk@0.9.2)",
                    "severity": ThreatIntelSeverity.HIGH.value,
                    "source_name": "OSV.dev / OpenSSF Malicious Packages Advisory (Simulated)",
                    "source_reliability": SourceReliability.HIGH.value,
                    "observed_at": now - timedelta(hours=14),
                    "confidence_score": 0.87,
                    "safe_excerpt": (
                        f"Client bundle on {target.hostname} references promo-carousel-analytics-sdk@0.9.2 "
                        "(Unknown license; flagged under simulated advisory GHSA-demo-9x4q-7p2m) alongside "
                        "GPL-3.0 copyleft bundle and outdated lodash@4.17.15 / jquery@3.4.1."
                    ),
                    "evidence_json": {
                        "package_name": "promo-carousel-analytics-sdk",
                        "version": "0.9.2",
                        "ecosystem": "cdn-js",
                        "license_type": "Unknown",
                        "advisory_id": "GHSA-demo-9x4q-7p2m",
                        "hostname": target.hostname,
                        "related_oss_issues": [
                            "bank-pdf-statement-viewer@2.1.0 (GPL-3.0 High license risk)",
                            "lodash@4.17.15 (CVE-2020-8203, CVE-2021-23337)",
                            "jquery@3.4.1 (CVE-2020-11022, CVE-2020-11023)",
                        ],
                    },
                    "recommended_action": (
                        f"Remove promo-carousel-analytics-sdk@0.9.2 from {target.hostname}, upgrade lodash to >=4.17.21 "
                        "and jQuery to >=3.7.1, and escalate GPL-3.0 statement-viewer bundle to Legal/OSS Governance."
                    ),
                }
            )

    def _append_generic_passive_leads(
        self,
        *,
        now: datetime,
        assets: Sequence[Asset],
        third_parties: Sequence[ThirdParty],
        oss_candidates: Sequence[Dict[str, Any]],
        asset_by_id: Dict[str, Asset],
        lead_candidates: List[Dict[str, Any]],
    ) -> None:
        """
        For real `live_passive` scans on allowlisted domains, generate ONLY strictly
        grounded leads from observed outdated/high-risk OSS or missing-SRI vendor signals
        — never invent synthetic dark-web or leak mentions for real targets.
        """
        for comp in oss_candidates:
            if not (comp["is_outdated"] or comp["license_risk"] == LicenseRisk.HIGH.value):
                continue
            asset = asset_by_id.get(comp["asset_id"])
            host = asset.hostname if asset else "unknown-host"
            pkg_ver = f"{comp['package_name']}@{comp['version'] or 'unversioned'}"
            lead_candidates.append(
                {
                    "asset_id": comp["asset_id"],
                    "vendor_id": None,
                    "category": ThreatIntelCategory.OSS_SUPPLY_RISK.value,
                    "indicator_value": f"{pkg_ver} ({host})",
                    "title": f"Outdated or High-Risk OSS Package Observed on {host}: {pkg_ver}",
                    "severity": ThreatIntelSeverity.MEDIUM.value,
                    "source_name": "AegisGraph Passive OSS / SPDX Inspector",
                    "source_reliability": SourceReliability.HIGH.value,
                    "observed_at": now,
                    "confidence_score": 0.78,
                    "safe_excerpt": (
                        f"Passively observed {pkg_ver} ({comp['ecosystem']}, license={comp['license_type']}) "
                        f"on {host}; outdated={comp['is_outdated']}."
                    ),
                    "evidence_json": comp["evidence_json"],
                    "recommended_action": f"Upgrade {comp['package_name']} on {host} to a supported version and confirm SPDX license compliance.",
                }
            )

        for v in third_parties:
            codes = {rf.get("code") for rf in (v.risk_factors_json or [])}
            if "MISSING_SRI_HASH" in codes and v.risk_score >= 60.0:
                lead_candidates.append(
                    {
                        "asset_id": None,
                        "vendor_id": v.id,
                        "category": ThreatIntelCategory.VENDOR_ADVISORY.value,
                        "indicator_value": v.domain,
                        "title": f"Supply-Chain Integrity Advisory: Unpinned External Script Vendor ({v.vendor_name})",
                        "severity": ThreatIntelSeverity.MEDIUM.value,
                        "source_name": "AegisGraph Passive Vendor Risk Correlator",
                        "source_reliability": SourceReliability.HIGH.value,
                        "observed_at": now,
                        "confidence_score": 0.85,
                        "safe_excerpt": (
                            f"External {v.tier} script host {v.domain} ({v.vendor_name}) is loaded without "
                            "Subresource Integrity (SRI) pinning."
                        ),
                        "evidence_json": {
                            "vendor_domain": v.domain,
                            "risk_factors": v.risk_factors_json or [],
                        },
                        "recommended_action": f"Pin SHA-384 SRI integrity attributes on scripts loaded from {v.domain}.",
                    }
                )
