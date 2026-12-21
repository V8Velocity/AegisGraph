"""
B-RISC Banking Risk Prioritization Engine (Phase 4).

Computes a transparent, deterministic 0–100 composite risk score:

    B-RISC = 0.25 * Exploitability
           + 0.25 * Business_Criticality
           + 0.20 * Exposure
           + 0.15 * Edge_WAF_Gap
           + 0.15 * Confidence

Every prioritized item stores all 5 sub-scores, their exact weighted
contributions, plain-English rationales, and underlying evidence so banking
security teams always see WHY an item ranked #1.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_inventory import APIInventory, ExposureLevel
from app.models.asset import Asset
from app.models.technology import Technology
from app.models.third_party import ThirdParty, VendorTier
from app.models.threat_intel import ThreatIntelLead, VerificationStatus
from app.models.vulnerability import AIVerdict, Vulnerability
from app.services.graph.attack_graph import compute_asset_business_criticality

BRISC_WEIGHTS = {
    "exploitability": 0.25,
    "business_criticality": 0.25,
    "exposure": 0.20,
    "edge_waf_gap": 0.15,
    "confidence": 0.15,
}


def _clamp100(value: float) -> float:
    return round(max(0.0, min(100.0, value)), 2)


def severity_tier_from_brisc(score: float) -> str:
    if score >= 80.0:
        return "Critical"
    if score >= 65.0:
        return "High"
    if score >= 45.0:
        return "Medium"
    return "Low"


@dataclass
class BRISCComputation:
    """Exact transparent output of the 5-factor B-RISC formula."""

    brisc_score: float
    severity_tier: str
    breakdown: Dict[str, Any]


def compute_brisc_score(
    *,
    exploitability: float,
    exploitability_reason: str,
    business_criticality: float,
    business_criticality_reason: str,
    exposure: float,
    exposure_reason: str,
    edge_waf_gap: float,
    edge_waf_gap_reason: str,
    confidence: float,
    confidence_reason: str,
) -> BRISCComputation:
    """Deterministic implementation of the 5-factor B-RISC weighted formula."""
    e_val = _clamp100(exploitability)
    b_val = _clamp100(business_criticality)
    x_val = _clamp100(exposure)
    w_val = _clamp100(edge_waf_gap)
    c_val = _clamp100(confidence)

    e_w = round(e_val * BRISC_WEIGHTS["exploitability"], 2)
    b_w = round(b_val * BRISC_WEIGHTS["business_criticality"], 2)
    x_w = round(x_val * BRISC_WEIGHTS["exposure"], 2)
    w_w = round(w_val * BRISC_WEIGHTS["edge_waf_gap"], 2)
    c_w = round(c_val * BRISC_WEIGHTS["confidence"], 2)

    composite = round(min(100.0, e_w + b_w + x_w + w_w + c_w), 2)
    tier = severity_tier_from_brisc(composite)

    return BRISCComputation(
        brisc_score=composite,
        severity_tier=tier,
        breakdown={
            "formula": "0.25(Exploitability) + 0.25(Business Criticality) + 0.20(Exposure) + 0.15(Edge/WAF Gap) + 0.15(Confidence)",
            "composite_score": composite,
            "severity_tier": tier,
            "factors": {
                "exploitability": {
                    "score": e_val,
                    "weight": BRISC_WEIGHTS["exploitability"],
                    "weighted_points": e_w,
                    "reason": exploitability_reason,
                },
                "business_criticality": {
                    "score": b_val,
                    "weight": BRISC_WEIGHTS["business_criticality"],
                    "weighted_points": b_w,
                    "reason": business_criticality_reason,
                },
                "exposure": {
                    "score": x_val,
                    "weight": BRISC_WEIGHTS["exposure"],
                    "weighted_points": x_w,
                    "reason": exposure_reason,
                },
                "edge_waf_gap": {
                    "score": w_val,
                    "weight": BRISC_WEIGHTS["edge_waf_gap"],
                    "weighted_points": w_w,
                    "reason": edge_waf_gap_reason,
                },
                "confidence": {
                    "score": c_val,
                    "weight": BRISC_WEIGHTS["confidence"],
                    "weighted_points": c_w,
                    "reason": confidence_reason,
                },
            },
        },
    )


def _compute_asset_edge_waf_gap(asset: Asset) -> tuple[float, str]:
    """Evaluate 0–100 Edge/WAF protection gap from passive WAF, CSP, HSTS & TLS telemetry."""
    gap = 20.0 if asset.cdn_waf else 88.0
    notes: List[str] = [
        f"Fronted by {asset.cdn_waf}" if asset.cdn_waf else "No WAF/CDN detected in front of host"
    ]

    http_ev = (asset.evidence_json or {}).get("http_evidence") or {}
    sec_headers = {k.lower(): v for k, v in (http_ev.get("security_headers") or {}).items()}
    if "strict-transport-security" not in sec_headers:
        gap += 6.0
        notes.append("missing HSTS header")
    if "content-security-policy" not in sec_headers:
        gap += 6.0
        notes.append("missing CSP header")

    tls = asset.tls_metadata_json or {}
    days_exp = tls.get("days_to_expiry")
    if isinstance(days_exp, (int, float)) and days_exp <= 30:
        gap += 8.0
        notes.append(f"TLS cert expires in {int(days_exp)} days")

    return _clamp100(gap), "; ".join(notes) + "."


def _compute_asset_exposure(asset: Asset, *, extra_boost: float = 0.0) -> tuple[float, str]:
    score = 45.0
    reasons = ["Publicly reachable on external internet"]
    if asset.is_shadow:
        score += 25.0
        reasons.append("uninventoried Shadow Asset")
    if asset.is_exposed_non_prod:
        score += 25.0
        reasons.append(f"exposed non-production ({asset.environment}) portal")
    if extra_boost > 0:
        score += extra_boost
    return _clamp100(score), "; ".join(reasons) + "."


class BRISCScorer:
    """Computes unified B-RISC prioritized risk queue across CVEs, assets, APIs & supply chain."""

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def get_prioritized_risks(
        self,
        *,
        org_id: Optional[str] = None,
        risk_type: Optional[str] = None,
        min_score: float = 0.0,
        include_false_positives: bool = False,
        limit: int = 50,
    ) -> Dict[str, Any]:
        """Compute and rank all organizational risks descending by B-RISC (0–100)."""
        asset_stmt = select(Asset)
        if org_id is not None:
            asset_stmt = asset_stmt.where(Asset.org_id == org_id)
        assets = (await self.db.execute(asset_stmt)).scalars().all()
        asset_by_id = {a.id: a for a in assets}
        asset_by_host = {a.hostname.lower(): a for a in assets}
        asset_ids = list(asset_by_id.keys())

        # Load ONLY analyst-confirmed threat-intel leads for transparent B-RISC elevation
        # (Uncorroborated or dismissed leads NEVER inflate risk scores!)
        ti_stmt = select(ThreatIntelLead).where(
            ThreatIntelLead.verification_status == VerificationStatus.ANALYST_CONFIRMED.value
        )
        if org_id is not None:
            ti_stmt = ti_stmt.where(ThreatIntelLead.org_id == org_id)
        confirmed_leads = (await self.db.execute(ti_stmt)).scalars().all()
        confirmed_by_asset: Dict[str, List[ThreatIntelLead]] = {}
        confirmed_by_vendor: Dict[str, List[ThreatIntelLead]] = {}
        for lead in confirmed_leads:
            if lead.asset_id:
                confirmed_by_asset.setdefault(lead.asset_id, []).append(lead)
            if lead.vendor_id:
                confirmed_by_vendor.setdefault(lead.vendor_id, []).append(lead)

        def _ti_boost(leads: List[ThreatIntelLead]) -> tuple[float, str, List[Dict[str, Any]]]:
            if not leads:
                return 0.0, "", []
            sev_points = {"CRITICAL": 12.0, "HIGH": 8.0, "MEDIUM": 4.0, "LOW": 2.0}
            boost = min(15.0, sum(sev_points.get(l.severity.upper(), 4.0) for l in leads))
            labels = [f"{l.category} ({l.indicator_value})" for l in leads[:2]]
            note = f" + Confirmed Threat Intel (+{boost:.0f}): {', '.join(labels)}."
            summary_list = [
                {
                    "lead_id": l.id,
                    "category": l.category,
                    "severity": l.severity,
                    "indicator_value": l.indicator_value,
                    "source_name": l.source_name,
                }
                for l in leads
            ]
            return boost, note, summary_list

        items: List[Dict[str, Any]] = []

        # ------------------------------------------------------------------
        # 1. Verified Vulnerabilities (Phase 3 CVEs with AI Judge Verdicts)
        # ------------------------------------------------------------------
        if asset_ids and risk_type in {None, "vulnerability"}:
            vulns = (
                await self.db.execute(
                    select(Vulnerability).where(Vulnerability.asset_id.in_(asset_ids))
                )
            ).scalars().all()
            techs = (
                await self.db.execute(
                    select(Technology).where(Technology.asset_id.in_(asset_ids))
                )
            ).scalars().all()
            tech_by_id = {t.id: t for t in techs}

            for vuln in vulns:
                if (
                    not include_false_positives
                    and vuln.ai_verdict == AIVerdict.LIKELY_FALSE_POSITIVE.value
                ):
                    continue
                asset = asset_by_id.get(vuln.asset_id)
                if asset is None:
                    continue
                tech = tech_by_id.get(vuln.technology_id)

                # Exploitability from CISA KEV + EPSS + CVSS + AI Judge multiplier
                cvss_part = (vuln.cvss_score or 5.0) * 5.0  # up to 50
                epss_part = (vuln.epss_score or 0.0) * 35.0  # up to 35
                kev_part = 25.0 if vuln.is_cisa_kev else 0.0
                raw_expl = min(100.0, cvss_part + epss_part + kev_part)

                verdict_mult = {
                    AIVerdict.LIKELY_EXPLOITABLE.value: 1.0,
                    AIVerdict.NEEDS_MANUAL_REVIEW.value: 0.72,
                    AIVerdict.MITIGATED_BY_EDGE_WAF.value: 0.35,
                    AIVerdict.LIKELY_FALSE_POSITIVE.value: 0.08,
                }.get(vuln.ai_verdict, 0.70)
                expl_base = _clamp100(raw_expl * verdict_mult)
                ti_boost, ti_note, ti_refs = _ti_boost(confirmed_by_asset.get(asset.id, []))
                expl = _clamp100(expl_base + ti_boost)

                crit = compute_asset_business_criticality(
                    asset.hostname, asset.environment, asset.asset_type
                )
                exp_score, exp_reason = _compute_asset_exposure(asset)
                waf_gap, waf_reason = _compute_asset_edge_waf_gap(asset)
                conf_score = _clamp100(vuln.ai_confidence * 100.0)

                brisc = compute_brisc_score(
                    exploitability=expl,
                    exploitability_reason=(
                        f"{vuln.cve_id}: CVSS {vuln.cvss_score}, EPSS {(vuln.epss_score or 0)*100:.1f}%, "
                        f"CISA KEV={vuln.is_cisa_kev}, AI verdict='{vuln.ai_verdict}'.{ti_note}"
                    ),
                    business_criticality=crit,
                    business_criticality_reason=(
                        f"{asset.hostname} ({asset.environment} {asset.asset_type}) banking criticality."
                    ),
                    exposure=exp_score,
                    exposure_reason=exp_reason,
                    edge_waf_gap=waf_gap,
                    edge_waf_gap_reason=waf_reason,
                    confidence=conf_score,
                    confidence_reason=f"Two-Stage AI Judge confidence {vuln.ai_confidence:.0%}.",
                )

                prod_label = (
                    f"{tech.product_name} {tech.raw_version or ''}".strip()
                    if tech
                    else "Detected stack"
                )
                items.append(
                    {
                        "risk_id": f"vuln:{vuln.id}",
                        "org_id": asset.org_id,
                        "risk_type": "vulnerability",
                        "title": f"{vuln.cve_id} on {asset.hostname} ({prod_label}) — {vuln.ai_verdict}",
                        "asset_id": asset.id,
                        "asset_hostname": asset.hostname,
                        "environment": asset.environment,
                        "brisc_score": brisc.brisc_score,
                        "severity_tier": brisc.severity_tier,
                        "score_breakdown": brisc.breakdown,
                        "summary": vuln.ai_reasoning,
                        "recommended_action": vuln.remediation_steps,
                        "evidence_json": {
                            "cve_id": vuln.cve_id,
                            "cvss_score": vuln.cvss_score,
                            "epss_score": vuln.epss_score,
                            "is_cisa_kev": vuln.is_cisa_kev,
                            "ai_verdict": vuln.ai_verdict,
                            "mitigating_controls": vuln.mitigating_controls_json or [],
                            "tech_cpe": tech.normalized_cpe if tech else None,
                            **(
                                {"confirmed_threat_intel_leads": ti_refs}
                                if ti_refs
                                else {}
                            ),
                        },
                    }
                )

        # ------------------------------------------------------------------
        # 2. Exposed Non-Production & Uninventoried Shadow Assets
        # ------------------------------------------------------------------
        if risk_type in {None, "exposed_non_prod", "shadow_asset"}:
            for asset in assets:
                if not asset.is_exposed_non_prod and not asset.is_shadow:
                    continue
                r_type = "exposed_non_prod" if asset.is_exposed_non_prod else "shadow_asset"
                if risk_type is not None and risk_type != r_type:
                    continue

                crit = compute_asset_business_criticality(
                    asset.hostname, asset.environment, asset.asset_type
                )
                exp_score, exp_reason = _compute_asset_exposure(asset)
                waf_gap, waf_reason = _compute_asset_edge_waf_gap(asset)
                expl = 82.0 if (asset.is_exposed_non_prod and not asset.cdn_waf) else 66.0
                conf_score = _clamp100(
                    max(asset.attribution_confidence, asset.env_confidence) * 100.0
                )

                brisc = compute_brisc_score(
                    exploitability=expl,
                    exploitability_reason=(
                        f"Publicly accessible {asset.environment} {asset.asset_type} without CMDB governance"
                        f"{' or WAF' if not asset.cdn_waf else ''}."
                    ),
                    business_criticality=crit,
                    business_criticality_reason=f"{asset.hostname} ({asset.environment}) potential stepping-stone or data exposure.",
                    exposure=exp_score,
                    exposure_reason=exp_reason,
                    edge_waf_gap=waf_gap,
                    edge_waf_gap_reason=waf_reason,
                    confidence=conf_score,
                    confidence_reason=(
                        f"Attribution confidence {asset.attribution_confidence:.0%}, "
                        f"environment confidence {asset.env_confidence:.0%}."
                    ),
                )

                title = (
                    f"Exposed {asset.environment} Portal/Asset: {asset.hostname}"
                    if asset.is_exposed_non_prod
                    else f"Uninventoried Shadow Asset: {asset.hostname}"
                )
                action = (
                    f"Restrict {asset.hostname} behind corporate VPN/IP allowlist, remove public DNS exposure, "
                    f"and onboard or decommission in CMDB."
                    if asset.is_exposed_non_prod
                    else f"Verify ownership of {asset.hostname}, register in CMDB, and enforce enterprise WAF + TLS hygiene."
                )
                items.append(
                    {
                        "risk_id": f"asset:{asset.id}",
                        "org_id": asset.org_id,
                        "risk_type": r_type,
                        "title": title,
                        "asset_id": asset.id,
                        "asset_hostname": asset.hostname,
                        "environment": asset.environment,
                        "brisc_score": brisc.brisc_score,
                        "severity_tier": brisc.severity_tier,
                        "score_breakdown": brisc.breakdown,
                        "summary": (asset.evidence_json or {}).get("summary", title),
                        "recommended_action": action,
                        "evidence_json": {
                            "is_shadow": asset.is_shadow,
                            "is_exposed_non_prod": asset.is_exposed_non_prod,
                            "env_evidence": asset.env_evidence_json or [],
                            "attribution_signals": (asset.attribution_signals_json or {}).get("signals", []),
                        },
                    }
                )

        # ------------------------------------------------------------------
        # 3. High-Risk Leaked & Shadow APIs (Phase 2)
        # ------------------------------------------------------------------
        if asset_ids and risk_type in {None, "shadow_api"}:
            apis = (
                await self.db.execute(
                    select(APIInventory).where(
                        APIInventory.asset_id.in_(asset_ids),
                        APIInventory.is_shadow_api.is_(True),
                    )
                )
            ).scalars().all()
            for api in apis:
                # Prioritize Internal-Leaked, GraphQL, SOAP, or unauthenticated Shadow APIs
                if (
                    api.exposure_level != ExposureLevel.INTERNAL_LEAKED.value
                    and api.protocol not in {"GraphQL", "SOAP"}
                ):
                    continue
                asset = asset_by_id.get(api.asset_id)
                if asset is None:
                    continue

                is_leaked = api.exposure_level == ExposureLevel.INTERNAL_LEAKED.value
                expl = 84.0 if is_leaked else 68.0
                crit = compute_asset_business_criticality(
                    asset.hostname, asset.environment, asset.asset_type
                )
                exp_score, exp_reason = _compute_asset_exposure(
                    asset, extra_boost=20.0 if is_leaked else 10.0
                )
                waf_gap, waf_reason = _compute_asset_edge_waf_gap(asset)
                conf_score = _clamp100(api.confidence_score * 100.0)

                brisc = compute_brisc_score(
                    exploitability=expl,
                    exploitability_reason=(
                        f"Undocumented {api.protocol} API ({api.exposure_level}, auth={api.auth_mechanism}) "
                        f"discovered via {api.discovery_source}."
                    ),
                    business_criticality=crit,
                    business_criticality_reason=f"Referenced from {asset.hostname} ({asset.environment}).",
                    exposure=exp_score,
                    exposure_reason=f"{exp_reason} Endpoint leaked in public frontend/headers.",
                    edge_waf_gap=waf_gap,
                    edge_waf_gap_reason=waf_reason,
                    confidence=conf_score,
                    confidence_reason=f"Passive API forensic confidence {api.confidence_score:.0%}.",
                )

                items.append(
                    {
                        "risk_id": f"api:{api.id}",
                        "org_id": api.org_id,
                        "risk_type": "shadow_api",
                        "title": f"{'Leaked Non-Prod' if is_leaked else 'Undocumented Shadow'} {api.protocol} API: {api.endpoint_url}",
                        "asset_id": asset.id,
                        "asset_hostname": asset.hostname,
                        "environment": asset.environment,
                        "brisc_score": brisc.brisc_score,
                        "severity_tier": brisc.severity_tier,
                        "score_breakdown": brisc.breakdown,
                        "summary": (api.evidence_json or {}).get(
                            "summary", f"Shadow API {api.endpoint_url} found via {api.discovery_source}."
                        ),
                        "recommended_action": (
                            f"Remove hardcoded non-prod URL '{api.endpoint_url}' from production frontend bundles/CSP "
                            f"and place behind API Gateway with OpenAPI governance."
                            if is_leaked
                            else f"Document '{api.endpoint_url}' in API Gateway OpenAPI schema, disable GraphQL introspection "
                            f"if enabled, and enforce strict authentication."
                        ),
                        "evidence_json": api.evidence_json or {},
                    }
                )

        # ------------------------------------------------------------------
        # 4. High-Risk 3rd-Party & 4th-Party Supply Chain Dependencies (Phase 4)
        # ------------------------------------------------------------------
        if risk_type in {None, "supply_chain"}:
            tp_stmt = select(ThirdParty)
            if org_id is not None:
                tp_stmt = tp_stmt.where(ThirdParty.org_id == org_id)
            vendors = (await self.db.execute(tp_stmt)).scalars().all()

            for vendor in vendors:
                if vendor.risk_score < 45.0:
                    continue
                ev = vendor.evidence_json or {}
                impacted_hosts = list(ev.get("impacted_bank_assets") or [])
                prod_hosts = list(ev.get("impacted_prod_assets") or [])
                risk_codes = {rf.get("code") for rf in (vendor.risk_factors_json or [])}

                # Anchor criticality on highest-criticality impacted bank portal
                max_crit = 65.0
                anchor_asset: Optional[Asset] = None
                for h in impacted_hosts:
                    a = asset_by_host.get(h.lower())
                    if a is not None:
                        c = compute_asset_business_criticality(
                            a.hostname, a.environment, a.asset_type
                        )
                        if c >= max_crit:
                            max_crit = c
                            anchor_asset = a

                missing_sri = "MISSING_SRI_HASH" in risk_codes
                perm_csp = "PERMISSIVE_CSP_SCRIPT_SRC" in risk_codes
                v_ti_boost, v_ti_note, v_ti_refs = _ti_boost(
                    confirmed_by_vendor.get(vendor.id, [])
                )
                expl = min(100.0, vendor.risk_score + v_ti_boost)
                exp_score = _clamp100(55.0 + len(prod_hosts) * 18.0 + (15.0 if vendor.tier == VendorTier.FOURTH_PARTY.value else 0.0))
                waf_gap = 85.0 if (missing_sri and perm_csp) else 70.0 if missing_sri else 55.0

                brisc = compute_brisc_score(
                    exploitability=expl,
                    exploitability_reason=(
                        f"{vendor.tier} vendor '{vendor.vendor_name}' ({vendor.category}) risk score "
                        f"{vendor.risk_score}/100 ({', '.join(sorted(risk_codes)) or 'supply chain'}).{v_ti_note}"
                    ),
                    business_criticality=max_crit,
                    business_criticality_reason=(
                        f"Executes on/supports {len(prod_hosts)} Production portal(s): "
                        f"{', '.join(prod_hosts[:3]) or 'bank assets'}."
                    ),
                    exposure=exp_score,
                    exposure_reason=(
                        f"Shared across {len(impacted_hosts)} external bank asset(s) "
                        f"({vendor.tier} dependency)."
                    ),
                    edge_waf_gap=waf_gap,
                    edge_waf_gap_reason=(
                        "Client-side JS supply-chain scripts bypass server-side WAF; missing SRI/strict CSP leaves browser DOM exposed."
                        if missing_sri
                        else "Server-side edge WAF cannot inspect transitive vendor compromises."
                    ),
                    confidence=90.0,
                    confidence_reason="Directly verified from passive HTML script tags, CSP headers, and DNS routing.",
                )

                items.append(
                    {
                        "risk_id": f"third_party:{vendor.id}",
                        "org_id": vendor.org_id,
                        "risk_type": "supply_chain",
                        "title": f"{vendor.tier} Supply-Chain Risk: {vendor.vendor_name} ({vendor.domain})",
                        "asset_id": anchor_asset.id if anchor_asset else None,
                        "asset_hostname": anchor_asset.hostname if anchor_asset else (impacted_hosts[0] if impacted_hosts else vendor.domain),
                        "environment": anchor_asset.environment if anchor_asset else "Production",
                        "brisc_score": brisc.brisc_score,
                        "severity_tier": brisc.severity_tier,
                        "score_breakdown": brisc.breakdown,
                        "summary": (
                            f"{vendor.tier} vendor '{vendor.vendor_name}' ({vendor.domain}) impacts "
                            f"{len(impacted_hosts)} bank asset(s) with risk factors: "
                            f"{', '.join(sorted(risk_codes))}."
                        ),
                        "recommended_action": (
                            f"Pin SHA-384 SRI `integrity` attributes on scripts from '{vendor.domain}', "
                            f"tighten CSP `script-src`, and review {vendor.tier} vendor security posture."
                        ),
                        "evidence_json": {
                            "vendor_domain": vendor.domain,
                            "tier": vendor.tier,
                            "category": vendor.category,
                            "risk_factors": vendor.risk_factors_json or [],
                            "impacted_bank_assets": impacted_hosts,
                            **(
                                {"confirmed_threat_intel_leads": v_ti_refs}
                                if v_ti_refs
                                else {}
                            ),
                        },
                    }
                )

        # ------------------------------------------------------------------
        # 5. Analyst-Confirmed Active Threat Intelligence Leads (Phase 7)
        # ------------------------------------------------------------------
        if confirmed_leads and risk_type in {None, "threat_intel"}:
            sev_expl = {"CRITICAL": 92.0, "HIGH": 78.0, "MEDIUM": 60.0, "LOW": 40.0}
            for lead in confirmed_leads:
                asset = asset_by_id.get(lead.asset_id) if lead.asset_id else None
                crit = (
                    compute_asset_business_criticality(
                        asset.hostname, asset.environment, asset.asset_type
                    )
                    if asset
                    else 72.0
                )
                exp_score, exp_reason = (
                    _compute_asset_exposure(asset, extra_boost=12.0)
                    if asset
                    else (75.0, "External threat intelligence indicator linked to organization.")
                )
                waf_gap, waf_reason = (
                    _compute_asset_edge_waf_gap(asset)
                    if asset
                    else (70.0, "External leak/advisory vectors bypass perimeter WAF controls.")
                )
                expl = sev_expl.get(lead.severity.upper(), 65.0)
                conf_score = _clamp100(lead.confidence_score * 100.0)

                brisc = compute_brisc_score(
                    exploitability=expl,
                    exploitability_reason=(
                        f"Analyst-confirmed {lead.category} ({lead.severity}) from {lead.source_name}."
                    ),
                    business_criticality=crit,
                    business_criticality_reason=(
                        f"Impacts {asset.hostname} ({asset.environment})."
                        if asset
                        else f"Organizational indicator: {lead.indicator_value}."
                    ),
                    exposure=exp_score,
                    exposure_reason=exp_reason,
                    edge_waf_gap=waf_gap,
                    edge_waf_gap_reason=waf_reason,
                    confidence=conf_score,
                    confidence_reason=(
                        f"Analyst-confirmed lead (source reliability={lead.source_reliability}, "
                        f"confidence={lead.confidence_score:.0%})."
                    ),
                )

                items.append(
                    {
                        "risk_id": f"threat_intel:{lead.id}",
                        "org_id": lead.org_id,
                        "risk_type": "threat_intel",
                        "title": f"Confirmed Threat Intel: {lead.title}",
                        "asset_id": asset.id if asset else None,
                        "asset_hostname": asset.hostname if asset else lead.indicator_value,
                        "environment": asset.environment if asset else "External",
                        "brisc_score": brisc.brisc_score,
                        "severity_tier": brisc.severity_tier,
                        "score_breakdown": brisc.breakdown,
                        "summary": lead.safe_excerpt,
                        "recommended_action": lead.recommended_action,
                        "evidence_json": {
                            "lead_id": lead.id,
                            "category": lead.category,
                            "indicator_value": lead.indicator_value,
                            "source_name": lead.source_name,
                            "verification_status": lead.verification_status,
                            "analyst_rationale": lead.analyst_rationale,
                            "evidence": lead.evidence_json or {},
                        },
                    }
                )

        # Filter, sort deterministically (descending B-RISC, then stable tiebreaker), and assign rank
        filtered = [i for i in items if i["brisc_score"] >= min_score]
        filtered.sort(key=lambda x: (-x["brisc_score"], x["risk_type"], x["title"]))

        ranked: List[Dict[str, Any]] = []
        for idx, entry in enumerate(filtered[:limit], start=1):
            entry["rank"] = idx
            ranked.append(entry)

        tier_counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
        for entry in filtered:
            tier_counts[entry["severity_tier"]] = tier_counts.get(entry["severity_tier"], 0) + 1

        return {
            "total": len(filtered),
            "tier_counts": tier_counts,
            "formula": "B-RISC = 0.25(Exploitability) + 0.25(Business Criticality) + 0.20(Exposure) + 0.15(Edge/WAF Gap) + 0.15(Confidence)",
            "items": ranked,
        }
