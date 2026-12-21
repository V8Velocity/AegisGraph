"""
Discovery Scan Orchestrator (Phases 1 & 2).

Coordinates the end-to-end passive discovery pipeline:
  1. Build strict TargetAllowlist (Org DB scope + global ALLOWED_TARGETS)
  2. Validate every requested target domain BEFORE creating/running outbound jobs
  3. Execute either `live_passive` collectors (CT -> DNS -> HTTP/TLS) or `snapshot_replay`
  4. Run Phase 1 multi-signal AttributionEngine to score ownership & flag Shadow Assets
  5. Run Phase 2 EnvironmentClassifier (Production/UAT/QA/Dev/Testing/Sandbox + exposed non-prod)
  6. Run Phase 2 Passive API Inventory & JS Bundle Forensics (OpenAPI, JS AST, CSP, robots/sitemap)
  7. Upsert normalized `assets` & `apis` rows and append immutable `asset_snapshots`
  8. Finalize `scans` audit record with combined Phase 1 + Phase 2 `summary_json`
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.guardrails import (
    DomainRateLimiter,
    PassiveGuardrail,
    ScanMode,
    TargetAllowlist,
)
from app.models.api_inventory import APIInventory, ExposureLevel
from app.models.asset import Asset
from app.models.asset_snapshot import AssetSnapshot
from app.models.organization import Organization
from app.models.scan import Scan, ScanStatus
from app.models.technology import TechCategory, Technology
from app.models.third_party import ThirdParty, VendorTier
from app.models.vulnerability import Vulnerability
from app.services.api_inventory.correlator import reconcile_discovered_apis
from app.services.api_inventory.csp_inspector import inspect_csp_header
from app.services.api_inventory.js_ast_hunter import (
    JSASTHunter,
    analyze_js_bundle,
    extract_script_urls,
)
from app.services.api_inventory.spec_detector import (
    SpecDetector,
    parse_graphql_metadata,
    parse_openapi_spec,
    parse_robots_txt,
    parse_sitemap_xml,
)
from app.services.api_inventory.types import DiscoveredAPI, WebForensicsBundle
from app.services.classification.env_classifier import EnvironmentClassifier
from app.services.discovery.attribution_engine import AttributionEngine
from app.services.discovery.ct_collector import CTCollector
from app.services.discovery.dns_collector import DNSCollector
from app.services.discovery.http_tls_collector import HTTPTLSCollector
from app.services.discovery.snapshot_replay import load_snapshot_observations
from app.services.discovery.types import HostObservation
from app.services.graph.attack_graph import AttackGraphService
from app.services.monitoring.drift_engine import DriftEngine
from app.services.supply_chain.vendor_mapper import AssetSupplyChainInput, VendorMapper
from app.services.tech_cve.cve_judge import TwoStageCVEJudge
from app.services.tech_cve.tech_fingerprinter import (
    detect_version_change,
    fingerprint_technologies,
)
from app.services.tech_cve.threat_feeds import ThreatFeedService
from app.services.tech_cve.types import AssetContextForJudge, TriageFunnelMetrics
from app.services.threat_intel.intel_correlator import ThreatIntelCorrelator

logger = logging.getLogger(__name__)


def build_guardrail_for_org(
    org: Organization,
    mode: ScanMode,
    settings: Optional[Settings] = None,
) -> PassiveGuardrail:
    """Construct a PassiveGuardrail combining DB organization scope and env ALLOWED_TARGETS."""
    cfg = settings or get_settings()
    allowlist = TargetAllowlist(
        org_scope=org.allowed_scope or [],
        global_scope=cfg.allowed_targets_list,
        enforce_global=cfg.enforce_global_allowlist,
        block_private_ips=cfg.block_private_ips,
    )
    rate_limiter = DomainRateLimiter(
        rate_per_second=cfg.rate_limit_requests_per_second,
        burst=cfg.rate_limit_burst,
    )
    return PassiveGuardrail(
        allowlist=allowlist,
        mode=mode,
        rate_limiter=rate_limiter,
        user_agent=cfg.user_agent,
        http_timeout_seconds=cfg.http_timeout_seconds,
        dns_timeout_seconds=cfg.dns_timeout_seconds,
        ct_timeout_seconds=cfg.ct_timeout_seconds,
        max_hosts_per_scan=cfg.max_hosts_per_scan,
    )


class DiscoveryOrchestrator:
    """Executes authorized passive discovery, environment classification, and API forensics."""

    def __init__(
        self,
        db: AsyncSession,
        *,
        settings: Optional[Settings] = None,
    ) -> None:
        self.db = db
        self.settings = settings or get_settings()

    async def _collect_live_passive(
        self,
        target_domains: Sequence[str],
        guardrail: PassiveGuardrail,
    ) -> tuple[List[HostObservation], List[str]]:
        ct_collector = CTCollector(
            guardrail,
            base_url=self.settings.crt_sh_base_url,
        )
        dns_collector = DNSCollector(guardrail)
        http_tls_collector = HTTPTLSCollector(
            guardrail,
            enable_http=self.settings.enable_http_probe,
            enable_tls=self.settings.enable_tls_probe,
        )

        warnings: List[str] = []
        observations_by_host: Dict[str, HostObservation] = {}

        # Stage 1: Certificate Transparency passive discovery
        for seed in target_domains:
            ct_result = await ct_collector.collect(seed)
            warnings.extend(ct_result.warnings)
            for host in ct_result.discovered_hostnames:
                obs = observations_by_host.setdefault(
                    host,
                    HostObservation(hostname=host, discovery_sources=[]),
                )
                if "ct_logs" not in obs.discovery_sources:
                    obs.discovery_sources.append("ct_logs")
                obs.ct_records.extend(ct_result.certificates_by_host.get(host, []))

            if seed not in observations_by_host:
                observations_by_host[seed] = HostObservation(
                    hostname=seed,
                    discovery_sources=["seed_scope"],
                )

        # Stage 2 & 3: Passive DNS + Non-Intrusive HTTP/TLS Metadata per allowlisted host
        ordered_hosts = sorted(observations_by_host.keys())[: guardrail.max_hosts_per_scan]
        final_observations: List[HostObservation] = []

        for host in ordered_hosts:
            obs = observations_by_host[host]

            dns_bundle = await dns_collector.collect(host)
            obs.dns = dns_bundle
            if dns_bundle.ip_addresses or dns_bundle.cname_records or dns_bundle.ns_records:
                obs.discovery_sources.append("passive_dns")
            warnings.extend(dns_bundle.warnings)

            if dns_bundle.ip_addresses or dns_bundle.cname_records:
                try:
                    http_meta = await http_tls_collector.collect(
                        host,
                        resolved_ips=dns_bundle.ip_addresses,
                    )
                    obs.http_tls = http_meta
                    if http_meta.http_status is not None or http_meta.tls_metadata:
                        obs.discovery_sources.append("http_tls")
                    warnings.extend(http_meta.warnings)
                except Exception as exc:  # noqa: BLE001
                    warnings.append(f"HTTP/TLS inspection skipped for {host}: {exc}")

            final_observations.append(obs)

        return final_observations, warnings

    async def _collect_phase2_apis_for_host(
        self,
        obs: HostObservation,
        *,
        mode: ScanMode,
        guardrail: PassiveGuardrail,
    ) -> tuple[List[DiscoveredAPI], Optional[str]]:
        """
        Run Phase 2 API discovery (OpenAPI/Swagger, GraphQL, robots/sitemap,
        JS bundle AST/token forensics, and CSP header inspection) for a single host.
        Returns (reconciled_apis, robots_txt_content).
        """
        candidates: List[DiscoveredAPI] = []
        robots_txt: Optional[str] = None

        if mode == ScanMode.SNAPSHOT_REPLAY:
            forensics = obs.web_forensics or WebForensicsBundle()
            robots_txt = forensics.robots_txt

            for spec_path, spec_doc in forensics.openapi_specs.items():
                candidates.extend(
                    parse_openapi_spec(spec_doc, hostname=obs.hostname, spec_path=spec_path)
                )
            if forensics.graphql_introspection:
                gql_api = parse_graphql_metadata(
                    forensics.graphql_introspection, hostname=obs.hostname
                )
                if gql_api is not None:
                    candidates.append(gql_api)
            if forensics.robots_txt:
                candidates.extend(
                    parse_robots_txt(forensics.robots_txt, hostname=obs.hostname)
                )
            if forensics.sitemap_xml:
                candidates.extend(
                    parse_sitemap_xml(forensics.sitemap_xml, hostname=obs.hostname)
                )
            for bundle in forensics.js_bundles:
                candidates.extend(
                    analyze_js_bundle(
                        bundle.content,
                        script_url=bundle.script_url,
                        source_hostname=obs.hostname,
                    )
                )
            csp_header = forensics.csp_header or (
                obs.http_tls.csp_header if obs.http_tls else None
            )
            if csp_header:
                candidates.extend(
                    inspect_csp_header(csp_header, source_hostname=obs.hostname)
                )
        else:
            # Live passive mode: strictly rate-limited & allowlisted GET probes
            if obs.http_tls and obs.http_tls.http_status is not None:
                spec_detector = SpecDetector(guardrail)
                spec_apis, robots_txt, _ = await spec_detector.collect(obs.hostname)
                candidates.extend(spec_apis)

                if obs.http_tls.html_body:
                    js_hunter = JSASTHunter(guardrail)
                    js_apis, _ = await js_hunter.collect_from_html(
                        hostname=obs.hostname,
                        html_body=obs.http_tls.html_body,
                    )
                    candidates.extend(js_apis)

                if obs.http_tls.csp_header:
                    candidates.extend(
                        inspect_csp_header(
                            obs.http_tls.csp_header,
                            source_hostname=obs.hostname,
                        )
                    )

        return reconcile_discovered_apis(candidates), robots_txt

    async def run_scan(
        self,
        org: Organization,
        *,
        mode: ScanMode,
        target_domains: Optional[Sequence[str]] = None,
        snapshot_variant: Optional[str] = None,
    ) -> Scan:
        """
        Validate targets against banking guardrails, run Phase 1 passive discovery
        and Phase 2 environment classification & API forensics, persist results,
        and return the completed Scan.
        """
        guardrail = build_guardrail_for_org(org, mode=mode, settings=self.settings)

        requested_targets = list(target_domains or org.primary_domains or [])
        if not requested_targets:
            raise ValueError("No target domains specified and organization has no primary_domains.")

        # Hard-enforced allowlist validation BEFORE creating any scan job or outbound call
        validated_targets = [guardrail.validate_target(t) for t in requested_targets]

        started_at = datetime.now(timezone.utc)
        t0 = time.monotonic()

        scan = Scan(
            org_id=org.id,
            mode=mode.value,
            status=ScanStatus.RUNNING.value,
            target_domains=validated_targets,
            started_at=started_at,
            summary_json={},
        )
        self.db.add(scan)
        await self.db.flush()

        warnings: List[str] = []
        try:
            if mode == ScanMode.SNAPSHOT_REPLAY:
                observations = load_snapshot_observations(
                    validated_targets,
                    guardrail=guardrail,
                    org_name=org.name,
                    snapshot_variant=snapshot_variant,
                )
            else:
                observations, warnings = await self._collect_live_passive(
                    validated_targets,
                    guardrail=guardrail,
                )

            obs_by_host: Dict[str, HostObservation] = {obs.hostname: obs for obs in observations}

            engine = AttributionEngine(
                org_name=org.name,
                primary_domains=org.primary_domains or validated_targets,
                allowed_scope=org.allowed_scope or validated_targets,
                known_inventory=org.known_inventory or [],
                expected_tls_orgs=org.expected_tls_orgs or [org.name],
                brand_favicon_hashes=org.brand_favicon_hashes or [],
            )
            attributed = engine.attribute_batch(observations)

            env_classifier = EnvironmentClassifier(
                primary_domains=org.primary_domains or validated_targets,
                expected_tls_orgs=org.expected_tls_orgs or [org.name],
            )
            threat_feeds = ThreatFeedService(
                settings=self.settings,
                use_redis=(mode == ScanMode.LIVE_PASSIVE),
            )
            cve_judge = TwoStageCVEJudge(settings=self.settings)

            now = datetime.now(timezone.utc)
            new_assets_count = 0
            updated_assets_count = 0
            shadow_assets_count = 0
            confidence_bands = {"high": 0, "medium": 0, "low": 0}
            asset_type_counts: Dict[str, int] = {}

            # Phase 2 aggregate metrics
            environment_counts: Dict[str, int] = {}
            exposed_non_prod_count = 0
            total_apis_discovered = 0
            shadow_apis_detected = 0
            documented_apis_count = 0
            leaked_non_prod_apis_count = 0

            # Phase 3 aggregate metrics
            total_technologies_detected = 0
            version_changes_detected = 0
            triage_funnel = TriageFunnelMetrics()

            # Phase 4 collectors accumulated across all assets in this scan
            supply_chain_inputs: List[AssetSupplyChainInput] = []
            pending_snapshots: Dict[str, tuple[Asset, Dict[str, Any]]] = {}

            for item in attributed:
                obs = obs_by_host.get(item.hostname)

                # Phase 2A: Passive API discovery + robots.txt retrieval
                discovered_apis: List[DiscoveredAPI] = []
                robots_txt: Optional[str] = None
                if obs is not None:
                    try:
                        discovered_apis, robots_txt = await self._collect_phase2_apis_for_host(
                            obs,
                            mode=mode,
                            guardrail=guardrail,
                        )
                    except Exception as exc:  # noqa: BLE001
                        warnings.append(f"Phase 2 API forensics skipped for {item.hostname}: {exc}")

                # Phase 2B: Environment Classification
                env_result = env_classifier.classify(
                    hostname=item.hostname,
                    final_url=obs.http_tls.final_url if (obs and obs.http_tls) else None,
                    ip_addresses=item.ip_addresses,
                    cname_records=obs.dns.cname_records if (obs and obs.dns) else [],
                    tls_metadata=item.tls_metadata_json,
                    http_status=obs.http_tls.http_status if (obs and obs.http_tls) else None,
                    response_headers=obs.http_tls.response_headers if (obs and obs.http_tls) else {},
                    page_title=obs.http_tls.page_title if (obs and obs.http_tls) else None,
                    html_body=obs.http_tls.html_body if (obs and obs.http_tls) else None,
                    robots_txt=robots_txt,
                    cdn_waf=item.cdn_waf,
                )

                # Upsert Asset with both Phase 1 & Phase 2 fields
                stmt = select(Asset).where(
                    Asset.org_id == org.id,
                    Asset.hostname == item.hostname,
                )
                existing = (await self.db.execute(stmt)).scalar_one_or_none()

                if existing is None:
                    asset = Asset(
                        org_id=org.id,
                        hostname=item.hostname,
                        asset_type=item.asset_type,
                        is_shadow=item.is_shadow,
                        attribution_confidence=item.attribution_confidence,
                        attribution_signals_json=item.attribution_signals_json,
                        ip_addresses=item.ip_addresses,
                        asn=item.asn,
                        cloud_provider=item.cloud_provider,
                        cdn_waf=item.cdn_waf,
                        tls_metadata_json=item.tls_metadata_json,
                        favicon_hash=item.favicon_hash,
                        first_seen=now,
                        last_seen=now,
                        evidence_json=item.evidence_json,
                        environment=env_result.environment,
                        env_confidence=env_result.env_confidence,
                        env_evidence_json=env_result.env_evidence_json,
                        is_exposed_non_prod=env_result.is_exposed_non_prod,
                    )
                    self.db.add(asset)
                    await self.db.flush()
                    new_assets_count += 1
                else:
                    existing.asset_type = item.asset_type
                    existing.is_shadow = item.is_shadow
                    existing.attribution_confidence = item.attribution_confidence
                    existing.attribution_signals_json = item.attribution_signals_json
                    existing.ip_addresses = item.ip_addresses
                    existing.asn = item.asn
                    existing.cloud_provider = item.cloud_provider
                    existing.cdn_waf = item.cdn_waf
                    existing.tls_metadata_json = item.tls_metadata_json
                    existing.favicon_hash = item.favicon_hash
                    existing.last_seen = now
                    existing.evidence_json = item.evidence_json
                    existing.environment = env_result.environment
                    existing.env_confidence = env_result.env_confidence
                    existing.env_evidence_json = env_result.env_evidence_json
                    existing.is_exposed_non_prod = env_result.is_exposed_non_prod
                    asset = existing
                    updated_assets_count += 1

                # Upsert Phase 2 discovered APIs linked to this asset
                for api_item in discovered_apis:
                    api_stmt = select(APIInventory).where(
                        APIInventory.org_id == org.id,
                        APIInventory.asset_id == asset.id,
                        APIInventory.endpoint_url == api_item.endpoint_url,
                    )
                    existing_api = (await self.db.execute(api_stmt)).scalar_one_or_none()
                    if existing_api is None:
                        self.db.add(
                            APIInventory(
                                org_id=org.id,
                                asset_id=asset.id,
                                endpoint_url=api_item.endpoint_url,
                                protocol=api_item.protocol,
                                api_version=api_item.api_version,
                                auth_mechanism=api_item.auth_mechanism,
                                is_documented=api_item.is_documented,
                                is_shadow_api=api_item.is_shadow_api,
                                exposure_level=api_item.exposure_level,
                                discovery_source=api_item.discovery_source,
                                evidence_json=api_item.evidence_json,
                                confidence_score=api_item.confidence_score,
                                first_seen=now,
                                last_seen=now,
                            )
                        )
                    else:
                        existing_api.protocol = api_item.protocol
                        existing_api.api_version = api_item.api_version
                        existing_api.auth_mechanism = api_item.auth_mechanism
                        existing_api.is_documented = api_item.is_documented
                        existing_api.is_shadow_api = api_item.is_shadow_api
                        existing_api.exposure_level = api_item.exposure_level
                        existing_api.discovery_source = api_item.discovery_source
                        existing_api.evidence_json = api_item.evidence_json
                        existing_api.confidence_score = api_item.confidence_score
                        existing_api.last_seen = now

                    total_apis_discovered += 1
                    if api_item.is_shadow_api:
                        shadow_apis_detected += 1
                    if api_item.is_documented:
                        documented_apis_count += 1
                    if api_item.exposure_level == ExposureLevel.INTERNAL_LEAKED.value:
                        leaked_non_prod_apis_count += 1

                # Phase 3: Technology Fingerprinting, CPE Normalization, CVE Enrichment & Two-Stage AI Judge
                http_meta = obs.http_tls if obs else None
                html_body = http_meta.html_body if http_meta else None
                script_urls: List[str] = []
                if html_body:
                    script_urls.extend(extract_script_urls(html_body, f"https://{item.hostname}/"))
                if obs and obs.web_forensics:
                    for b in obs.web_forensics.js_bundles:
                        if b.script_url not in script_urls:
                            script_urls.append(b.script_url)

                detected_techs = fingerprint_technologies(
                    server_header=http_meta.server_header if http_meta else None,
                    x_powered_by=http_meta.x_powered_by if http_meta else None,
                    response_headers=http_meta.response_headers if http_meta else {},
                    html_body=html_body,
                    script_urls=script_urls,
                    cdn_waf=item.cdn_waf,
                    cloud_provider=item.cloud_provider,
                )

                detected_os_hints = [
                    t.product_name
                    for t in detected_techs
                    if t.category == TechCategory.OS.value
                ]
                for t in detected_techs:
                    if t.os_backport_distro and t.os_backport_distro not in detected_os_hints:
                        detected_os_hints.append(t.os_backport_distro)

                judge_ctx = AssetContextForJudge(
                    hostname=item.hostname,
                    environment=env_result.environment,
                    is_shadow=item.is_shadow,
                    is_exposed_non_prod=env_result.is_exposed_non_prod,
                    cdn_waf=item.cdn_waf,
                    cloud_provider=item.cloud_provider,
                    tls_metadata=item.tls_metadata_json,
                    security_headers=http_meta.security_headers if http_meta else {},
                    response_headers=http_meta.response_headers if http_meta else {},
                    exposed_api_count=len(discovered_apis),
                    shadow_api_count=sum(1 for a in discovered_apis if a.is_shadow_api),
                    detected_os_hints=detected_os_hints,
                )

                asset_tech_snapshot: List[Dict[str, Any]] = []
                asset_actionable_cves: List[Dict[str, Any]] = []

                for tech_item in detected_techs:
                    tech_stmt = select(Technology).where(
                        Technology.asset_id == asset.id,
                        Technology.category == tech_item.category,
                        Technology.product_name == tech_item.product_name,
                    )
                    existing_tech = (await self.db.execute(tech_stmt)).scalar_one_or_none()
                    if existing_tech is None:
                        tech_row = Technology(
                            asset_id=asset.id,
                            category=tech_item.category,
                            product_name=tech_item.product_name,
                            raw_version=tech_item.raw_version,
                            normalized_cpe=tech_item.normalized_cpe,
                            confidence_score=tech_item.confidence_score,
                            evidence_json=tech_item.evidence_json,
                            previous_version=None,
                            version_changed=False,
                            first_seen=now,
                            last_seen=now,
                        )
                        self.db.add(tech_row)
                        await self.db.flush()
                    else:
                        changed = detect_version_change(
                            existing_tech.raw_version, tech_item.raw_version
                        )
                        if changed:
                            existing_tech.previous_version = existing_tech.raw_version
                            existing_tech.version_changed = True
                            version_changes_detected += 1
                        else:
                            existing_tech.version_changed = False
                        existing_tech.raw_version = tech_item.raw_version
                        existing_tech.normalized_cpe = tech_item.normalized_cpe
                        existing_tech.confidence_score = tech_item.confidence_score
                        existing_tech.evidence_json = tech_item.evidence_json
                        existing_tech.last_seen = now
                        tech_row = existing_tech

                    total_technologies_detected += 1
                    asset_tech_snapshot.append(
                        {
                            "category": tech_row.category,
                            "product_name": tech_row.product_name,
                            "raw_version": tech_row.raw_version,
                            "normalized_cpe": tech_row.normalized_cpe,
                        }
                    )

                    # Enrich CVEs via NVD + EPSS + CISA KEV and adjudicate with Two-Stage AI Judge
                    if tech_item.normalized_cpe and tech_item.category not in {
                        TechCategory.OS.value,
                        TechCategory.CLOUD_CDN.value,
                    }:
                        cves = await threat_feeds.lookup_cves_for_cpe(
                            tech_item.normalized_cpe,
                            mode=mode,
                        )
                        # Account for naive unpinned NVD banner noise filtered out during CPE 2.3 normalization
                        naive_raw, naive_cpe = threat_feeds.get_naive_banner_noise_counts(
                            tech_item.normalized_cpe
                        )
                        if naive_raw > len(cves):
                            triage_funnel.raw_cves_matched += naive_raw - len(cves)
                        if naive_cpe > len(cves):
                            triage_funnel.after_cpe_norm += naive_cpe - len(cves)

                        for cve_rec in cves:
                            judged = await cve_judge.evaluate(
                                tech=tech_item,
                                cve=cve_rec,
                                ctx=judge_ctx,
                                mode=mode,
                                funnel=triage_funnel,
                            )
                            vuln_stmt = select(Vulnerability).where(
                                Vulnerability.asset_id == asset.id,
                                Vulnerability.technology_id == tech_row.id,
                                Vulnerability.cve_id == cve_rec.cve_id,
                            )
                            existing_vuln = (await self.db.execute(vuln_stmt)).scalar_one_or_none()
                            if existing_vuln is None:
                                self.db.add(
                                    Vulnerability(
                                        asset_id=asset.id,
                                        technology_id=tech_row.id,
                                        cve_id=cve_rec.cve_id,
                                        cvss_score=cve_rec.cvss_score,
                                        cvss_severity=cve_rec.cvss_severity,
                                        epss_score=cve_rec.epss_score,
                                        epss_percentile=cve_rec.epss_percentile,
                                        is_cisa_kev=cve_rec.is_cisa_kev,
                                        raw_description=cve_rec.raw_description,
                                        ai_verdict=judged.ai_verdict,
                                        ai_confidence=judged.ai_confidence,
                                        ai_reasoning=judged.ai_reasoning,
                                        mitigating_controls_json=judged.mitigating_controls,
                                        evidence_json=judged.evidence_json,
                                        remediation_steps=judged.remediation_steps,
                                        first_seen=now,
                                        last_seen=now,
                                    )
                                )
                            else:
                                existing_vuln.cvss_score = cve_rec.cvss_score
                                existing_vuln.cvss_severity = cve_rec.cvss_severity
                                existing_vuln.epss_score = cve_rec.epss_score
                                existing_vuln.epss_percentile = cve_rec.epss_percentile
                                existing_vuln.is_cisa_kev = cve_rec.is_cisa_kev
                                existing_vuln.raw_description = cve_rec.raw_description
                                existing_vuln.ai_verdict = judged.ai_verdict
                                existing_vuln.ai_confidence = judged.ai_confidence
                                existing_vuln.ai_reasoning = judged.ai_reasoning
                                existing_vuln.mitigating_controls_json = judged.mitigating_controls
                                existing_vuln.evidence_json = judged.evidence_json
                                existing_vuln.remediation_steps = judged.remediation_steps
                                existing_vuln.last_seen = now

                            if judged.ai_verdict in {"Likely Exploitable", "Needs Manual Review"}:
                                asset_actionable_cves.append(
                                    {
                                        "cve_id": cve_rec.cve_id,
                                        "ai_verdict": judged.ai_verdict,
                                        "is_cisa_kev": cve_rec.is_cisa_kev,
                                        "epss_score": cve_rec.epss_score,
                                        "product_name": tech_item.product_name,
                                    }
                                )

                # Queue asset telemetry for Phase 4 Supply-Chain discovery & full snapshot persistence
                supply_chain_inputs.append(
                    AssetSupplyChainInput(
                        hostname=item.hostname,
                        environment=env_result.environment,
                        is_shadow=item.is_shadow,
                        html_body=html_body,
                        csp_header=http_meta.csp_header if http_meta else None,
                        cname_records=obs.dns.cname_records if (obs and obs.dns) else [],
                        ns_records=obs.dns.ns_records if (obs and obs.dns) else [],
                        mx_records=obs.dns.mx_records if (obs and obs.dns) else [],
                        txt_records=obs.dns.txt_records if (obs and obs.dns) else [],
                        tls_issuer_org=(item.tls_metadata_json or {}).get("issuer_org"),
                    )
                )

                enriched_raw_state = dict(item.raw_state_json)
                enriched_raw_state["environment"] = env_result.environment
                enriched_raw_state["env_confidence"] = env_result.env_confidence
                enriched_raw_state["is_exposed_non_prod"] = env_result.is_exposed_non_prod
                enriched_raw_state["csp_header"] = http_meta.csp_header if http_meta else None
                enriched_raw_state["discovered_api_count"] = len(discovered_apis)
                enriched_raw_state["shadow_api_count"] = sum(
                    1 for a in discovered_apis if a.is_shadow_api
                )
                enriched_raw_state["apis"] = [
                    {
                        "endpoint_url": a.endpoint_url,
                        "protocol": a.protocol,
                        "is_shadow_api": a.is_shadow_api,
                        "exposure_level": a.exposure_level,
                        "discovery_source": a.discovery_source,
                    }
                    for a in discovered_apis
                ]
                enriched_raw_state["technologies"] = asset_tech_snapshot
                enriched_raw_state["actionable_cve_count"] = len(asset_actionable_cves)
                enriched_raw_state["actionable_cves"] = asset_actionable_cves
                enriched_raw_state["third_parties"] = []
                pending_snapshots[item.hostname.lower()] = (asset, enriched_raw_state)

                if item.is_shadow:
                    shadow_assets_count += 1
                band = item.attribution_signals_json.get("confidence_band", "low")
                confidence_bands[band] = confidence_bands.get(band, 0) + 1
                asset_type_counts[item.asset_type] = (
                    asset_type_counts.get(item.asset_type, 0) + 1
                )
                environment_counts[env_result.environment] = (
                    environment_counts.get(env_result.environment, 0) + 1
                )
                if env_result.is_exposed_non_prod:
                    exposed_non_prod_count += 1

            # ------------------------------------------------------------------
            # Phase 4A: Third-Party & 4th-Party Transitive Supply-Chain Mapping
            # ------------------------------------------------------------------
            vendor_mapper = VendorMapper(primary_domains=org.primary_domains or validated_targets)
            discovered_vendors, sc_edges = await vendor_mapper.discover_supply_chain(
                supply_chain_inputs,
                mode=mode,
            )

            third_party_count = 0
            fourth_party_count = 0
            for v in discovered_vendors:
                tp_stmt = select(ThirdParty).where(
                    ThirdParty.org_id == org.id,
                    ThirdParty.domain == v.domain,
                )
                existing_tp = (await self.db.execute(tp_stmt)).scalar_one_or_none()
                if existing_tp is None:
                    self.db.add(
                        ThirdParty(
                            org_id=org.id,
                            vendor_name=v.vendor_name,
                            domain=v.domain,
                            category=v.category,
                            tier=v.tier,
                            risk_score=v.risk_score,
                            risk_factors_json=v.risk_factors_json,
                            evidence_json=v.evidence_json,
                            first_seen=now,
                            last_seen=now,
                        )
                    )
                else:
                    existing_tp.vendor_name = v.vendor_name
                    existing_tp.category = v.category
                    existing_tp.tier = v.tier
                    existing_tp.risk_score = v.risk_score
                    existing_tp.risk_factors_json = v.risk_factors_json
                    existing_tp.evidence_json = v.evidence_json
                    existing_tp.last_seen = now

                if v.tier == VendorTier.FOURTH_PARTY.value:
                    fourth_party_count += 1
                else:
                    third_party_count += 1

                # Attach vendor summary to each impacted asset's snapshot for DriftEngine
                for impacted_host in (v.evidence_json or {}).get("impacted_bank_assets") or []:
                    snap_pair = pending_snapshots.get(impacted_host.lower())
                    if snap_pair is not None:
                        snap_pair[1]["third_parties"].append(
                            {
                                "domain": v.domain,
                                "vendor_name": v.vendor_name,
                                "tier": v.tier,
                                "category": v.category,
                                "risk_score": v.risk_score,
                            }
                        )

            await self.db.flush()

            # Persist immutable AssetSnapshot rows now enriched with Phases 1–4 telemetry
            for _host, (asset_row, state_payload) in pending_snapshots.items():
                self.db.add(
                    AssetSnapshot(
                        scan_id=scan.id,
                        asset_id=asset_row.id,
                        raw_state_json=state_payload,
                        captured_at=now,
                    )
                )
            await self.db.flush()

            # ------------------------------------------------------------------
            # Phase 4B: Sync Typed Attack Surface Graph Edges (dependency_edges)
            # ------------------------------------------------------------------
            graph_service = AttackGraphService(
                self.db, graph_backend=self.settings.graph_backend
            )
            graph_edges_synced = await graph_service.sync_org_edges(
                org_id=org.id,
                supply_chain_edges=sc_edges,
            )

            # ------------------------------------------------------------------
            # Phase 4C: Continuous Monitoring Scan-Diff Drift Detection
            # ------------------------------------------------------------------
            drift_engine = DriftEngine(
                self.db,
                cert_warning_days=self.settings.cert_expiry_warning_days,
            )
            prev_scan_id, drift_events = await drift_engine.detect_and_store_drift(
                org_id=org.id,
                current_scan_id=scan.id,
            )

            # ------------------------------------------------------------------
            # Phase 7: Lawful Threat Intelligence, Leak Leads & OSS Advisories
            # ------------------------------------------------------------------
            org_assets = (
                await self.db.execute(select(Asset).where(Asset.org_id == org.id))
            ).scalars().all()
            org_asset_ids = [a.id for a in org_assets]
            org_third_parties = (
                await self.db.execute(select(ThirdParty).where(ThirdParty.org_id == org.id))
            ).scalars().all()
            org_techs = (
                (
                    await self.db.execute(
                        select(Technology).where(Technology.asset_id.in_(org_asset_ids))
                    )
                ).scalars().all()
                if org_asset_ids
                else []
            )
            org_vulns = (
                (
                    await self.db.execute(
                        select(Vulnerability).where(Vulnerability.asset_id.in_(org_asset_ids))
                    )
                ).scalars().all()
                if org_asset_ids
                else []
            )

            intel_correlator = ThreatIntelCorrelator(self.db)
            intel_stats = await intel_correlator.correlate_and_persist(
                org=org,
                mode=mode,
                assets=org_assets,
                third_parties=org_third_parties,
                technologies=org_techs,
                vulnerabilities=org_vulns,
            )

            duration_ms = int((time.monotonic() - t0) * 1000)
            scan.status = ScanStatus.COMPLETED.value
            scan.completed_at = datetime.now(timezone.utc)
            scan.summary_json = {
                "mode": mode.value,
                "target_domains": validated_targets,
                "total_assets_discovered": len(attributed),
                "new_assets": new_assets_count,
                "updated_assets": updated_assets_count,
                "shadow_assets_detected": shadow_assets_count,
                "known_assets_verified": len(attributed) - shadow_assets_count,
                "snapshots_recorded": len(attributed),
                "confidence_breakdown": confidence_bands,
                "asset_types": asset_type_counts,
                "environment_counts": environment_counts,
                "exposed_non_prod_count": exposed_non_prod_count,
                "total_apis_discovered": total_apis_discovered,
                "shadow_apis_detected": shadow_apis_detected,
                "documented_apis_count": documented_apis_count,
                "leaked_non_prod_apis_count": leaked_non_prod_apis_count,
                "total_technologies_detected": total_technologies_detected,
                "version_changes_detected": version_changes_detected,
                "triage_funnel": triage_funnel.to_dict(),
                "third_party_vendors_count": third_party_count,
                "fourth_party_vendors_count": fourth_party_count,
                "graph_edges_synced": graph_edges_synced,
                "previous_scan_id": prev_scan_id,
                "drift_events_detected": len(drift_events),
                "threat_intel_leads_count": intel_stats["threat_intel_leads_count"],
                "oss_components_count": intel_stats["oss_components_count"],
                "duration_ms": duration_ms,
                "warnings_count": len(warnings),
                "warnings": warnings[:20],
            }
            await self.db.commit()
            await self.db.refresh(scan)
            return scan

        except Exception as exc:
            logger.exception("Discovery scan %s failed: %s", scan.id, exc)
            scan.status = ScanStatus.FAILED.value
            scan.completed_at = datetime.now(timezone.utc)
            scan.error_message = str(exc)
            scan.summary_json = {"error": str(exc), "warnings": warnings[:20]}
            await self.db.commit()
            await self.db.refresh(scan)
            raise
