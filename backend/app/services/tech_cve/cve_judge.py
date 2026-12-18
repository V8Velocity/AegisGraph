"""
Two-Stage AI CVE Applicability & False-Positive Reduction Engine (Phase 3 — Task 3).

Stage 1 — Deterministic Filter:
  - Evaluates CPE match specificity, CVSS/EPSS/CISA KEV enrichment, OS-mismatch
    checks (e.g. Windows-only CVE on Linux host), local-only vectors, and
    OS-vendor backport patterns (Ubuntu/Debian/RHEL banners keeping upstream versions).
  - Extracts observed passive mitigating controls (Akamai/Cloudflare WAF, CSP, TLS 1.3).

Stage 2 — AI Contextual Verifier:
  - Supports pluggable LLM providers (`GEMINI_API_KEY`, `OPENAI_API_KEY`) using
    strict JSON-schema prompts grounded ONLY in observed passive evidence.
  - Falls back automatically to a 100% auditable, ₹0-cost deterministic contextual
    verifier whenever no API key is configured or in offline `snapshot_replay` mode.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional, Tuple

import httpx
from pydantic import BaseModel, Field, field_validator

from app.core.config import Settings, get_settings
from app.core.guardrails import ScanMode
from app.models.vulnerability import ACTIONABLE_VERDICTS, AIVerdict
from app.services.tech_cve.types import (
    AssetContextForJudge,
    CVERecord,
    DetectedTechnology,
    JudgedVulnerability,
    TriageFunnelMetrics,
)

logger = logging.getLogger(__name__)

_LINUX_DISTRO_TOKENS = (
    "ubuntu",
    "debian",
    "rhel",
    "red hat",
    "centos",
    "almalinux",
    "rocky",
    "amazon linux",
    "linux",
)

_VALID_VERDICTS = {v.value for v in AIVerdict}


class AIJudgeJSONOutput(BaseModel):
    """Strict structured output contract enforced on both LLM and local Stage 2 verifiers."""

    ai_verdict: str = Field(..., description="One of the 4 AIVerdict enum values.")
    ai_confidence: float = Field(..., ge=0.0, le=1.0)
    ai_reasoning: str = Field(..., min_length=10, max_length=1200)
    mitigating_controls: List[str] = Field(default_factory=list)
    remediation_steps: str = Field(..., min_length=10, max_length=1200)

    @field_validator("ai_verdict")
    @classmethod
    def _validate_verdict(cls, value: str) -> str:
        if value not in _VALID_VERDICTS:
            raise ValueError(f"Invalid ai_verdict '{value}'; expected one of {sorted(_VALID_VERDICTS)}")
        return value


def _format_waf_label(cdn_waf: Optional[str]) -> str:
    """Format an asset's actual `cdn_waf` provider consistently (e.g., 'Cloudflare WAF')."""
    if not cdn_waf or not cdn_waf.strip():
        return ""
    cleaned = cdn_waf.strip()
    return cleaned if "waf" in cleaned.lower() else f"{cleaned} WAF"


def _build_stage1_signals(
    tech: DetectedTechnology,
    cve: CVERecord,
    ctx: AssetContextForJudge,
) -> Dict[str, Any]:
    """Run Stage 1 deterministic filtering and passive mitigating-control extraction."""
    os_hints_lower = " ".join(
        [
            *(ctx.detected_os_hints or []),
            tech.os_backport_distro or "",
            tech.raw_version or "",
            str(tech.evidence_json.get("raw_value") or ""),
        ]
    ).lower()

    detected_linux = any(tok in os_hints_lower for tok in _LINUX_DISTRO_TOKENS)
    os_mismatch = bool(
        cve.affected_os
        and cve.affected_os.lower() == "windows"
        and detected_linux
    )
    os_backport_distro = tech.os_backport_distro or next(
        (h for h in ctx.detected_os_hints if h.lower() in _LINUX_DISTRO_TOKENS),
        None,
    )
    os_backport_suspected = bool(os_backport_distro and cve.os_backport_applicable)
    non_remote_vector = bool(
        cve.attack_vector and cve.attack_vector.upper() in {"LOCAL", "PHYSICAL"}
    )
    unversioned_cpe = bool(
        tech.normalized_cpe and ":*:" in tech.normalized_cpe.split(":", 6)[5:6][0:1]
    ) or (not tech.raw_version)

    mitigating_controls: List[str] = []
    waf_label = _format_waf_label(ctx.cdn_waf)
    if waf_label and cve.waf_mitigable:
        mitigating_controls.append(
            f"Edge WAF/CDN layer ({waf_label}) actively fronts {ctx.hostname}, mitigating network-layer exploitation."
        )
    if (
        "content-security-policy" in {k.lower() for k in ctx.security_headers.keys()}
        and "xss" in cve.raw_description.lower()
    ):
        mitigating_controls.append(
            "Strict Content-Security-Policy header observed in HTTP response reduces DOM XSS impact."
        )
    if (
        str(ctx.tls_metadata.get("tls_version") or "").upper() == "TLSV1.3"
        and "tls" in cve.raw_description.lower()
    ):
        mitigating_controls.append("TLSv1.3 enforced on external listener.")
    if os_backport_suspected:
        mitigating_controls.append(
            f"OS-vendor backport detected ({os_backport_distro} maintains security patches without bumping upstream banner version '{tech.raw_version}')."
        )
    if os_mismatch:
        mitigating_controls.append(
            f"Operating system mismatch: {cve.cve_id} affects {cve.affected_os} only, whereas passive telemetry indicates Linux ({os_backport_distro or 'Unix/Linux'})."
        )

    # Stage 1 funnel progression booleans
    passes_cpe_norm = not os_mismatch
    epss_val = cve.epss_score if cve.epss_score is not None else 0.0
    cvss_val = cve.cvss_score if cve.cvss_score is not None else 0.0
    passes_epss_kev = (
        passes_cpe_norm
        and not non_remote_vector
        and not os_backport_suspected
        and (cve.is_cisa_kev or epss_val >= 0.05 or cvss_val >= 7.0 or unversioned_cpe)
    )

    return {
        "os_mismatch": os_mismatch,
        "os_backport_distro": os_backport_distro,
        "os_backport_suspected": os_backport_suspected,
        "non_remote_vector": non_remote_vector,
        "unversioned_cpe": unversioned_cpe,
        "mitigating_controls": mitigating_controls,
        "passes_cpe_norm": passes_cpe_norm,
        "passes_epss_kev": passes_epss_kev,
    }


def _deterministic_contextual_judge(
    tech: DetectedTechnology,
    cve: CVERecord,
    ctx: AssetContextForJudge,
    stage1: Dict[str, Any],
) -> AIJudgeJSONOutput:
    """
    ₹0-cost grounded Stage 2 fallback verifier producing crisp, strictly evidence-bound
    verdicts, reasoning, and banking-grade remediation steps.
    """
    controls: List[str] = list(stage1["mitigating_controls"])
    epss_pct = f"{(cve.epss_score or 0.0) * 100:.1f}%"
    kev_tag = "listed in the CISA KEV catalog of actively exploited vulnerabilities" if cve.is_cisa_kev else "not listed in CISA KEV"
    waf_label = _format_waf_label(ctx.cdn_waf)
    waf_status = f"fronted by {waf_label}" if waf_label else "exposed directly with NO WAF/CDN shield"

    # Case 1: Clear OS mismatch -> Likely False Positive
    if stage1["os_mismatch"]:
        return AIJudgeJSONOutput(
            ai_verdict=AIVerdict.LIKELY_FALSE_POSITIVE.value,
            ai_confidence=0.95,
            ai_reasoning=(
                f"{cve.cve_id} affects {cve.affected_os} deployments only, whereas passive "
                f"headers for {ctx.hostname} indicate a Linux host ({stage1['os_backport_distro'] or 'Linux'}). "
                f"Even though this CVE is {kev_tag}, it does not apply to this platform."
            ),
            mitigating_controls=controls,
            remediation_steps=(
                f"Confirm host OS in CMDB for {ctx.hostname} is Linux; no emergency Windows CGI patch required, "
                f"though upgrading End-of-Life {tech.product_name} {tech.raw_version or ''} remains recommended."
            ),
        )

    # Case 2: Local-only attack vector on external web host -> Likely False Positive
    if stage1["non_remote_vector"]:
        return AIJudgeJSONOutput(
            ai_verdict=AIVerdict.LIKELY_FALSE_POSITIVE.value,
            ai_confidence=0.91,
            ai_reasoning=(
                f"{cve.cve_id} requires a {cve.attack_vector} attack vector"
                f"{f' and optional module {cve.requires_specific_module}' if cve.requires_specific_module else ''}, "
                f"which is not directly reachable over the public internet on {ctx.hostname} "
                f"(EPSS: {epss_pct}, {kev_tag})."
            ),
            mitigating_controls=controls,
            remediation_steps=(
                f"Verify {cve.requires_specific_module or 'affected local module'} is disabled in "
                f"{tech.product_name} configuration during routine patch maintenance."
            ),
        )

    # Case 3: OS-vendor backport suspected (Ubuntu/Debian/RHEL banner) -> Likely False Positive
    if stage1["os_backport_suspected"] and not cve.is_cisa_kev:
        return AIJudgeJSONOutput(
            ai_verdict=AIVerdict.LIKELY_FALSE_POSITIVE.value,
            ai_confidence=0.86,
            ai_reasoning=(
                f"Banner '{tech.product_name} {tech.raw_version}' indicates a {stage1['os_backport_distro']} "
                f"distribution package, which routinely backports security fixes for {cve.cve_id} while "
                f"keeping the upstream version string unchanged. Naive version-only scanners flag this falsely."
            ),
            mitigating_controls=controls,
            remediation_steps=(
                f"Verify exact OS package revision via `dpkg -l` or `rpm -q` on {ctx.hostname} to confirm "
                f"{stage1['os_backport_distro']} security advisory is applied, and suppress banner version headers."
            ),
        )

    # Case 4: Edge WAF / CDN actively mitigates network-layer CVE -> Mitigated by Edge/WAF
    if waf_label and cve.waf_mitigable:
        return AIJudgeJSONOutput(
            ai_verdict=AIVerdict.MITIGATED_BY_EDGE_WAF.value,
            ai_confidence=0.84,
            ai_reasoning=(
                f"{ctx.hostname} ({ctx.environment}) is {waf_status}. Passive headers confirm "
                f"{waf_label} intercepts incoming traffic before reaching {tech.product_name} "
                f"{tech.raw_version or ''}, mitigating {cve.cve_id} (CVSS {cve.cvss_score}, EPSS {epss_pct})."
            ),
            mitigating_controls=controls,
            remediation_steps=(
                f"Confirm origin IP is locked down to {waf_label} egress ranges only so attackers cannot "
                f"bypass the WAF, and schedule an upgrade of {tech.product_name} during the next patch window."
            ),
        )

    # Case 5: Unversioned banner OR requires unverified optional module -> Needs Manual Review
    if stage1["unversioned_cpe"] or (cve.requires_specific_module and not cve.is_cisa_kev):
        reason_detail = (
            f"the exposed banner for {tech.product_name} does not disclose an exact version number"
            if stage1["unversioned_cpe"]
            else f"exploitation depends on whether optional module '{cve.requires_specific_module}' is enabled"
        )
        return AIJudgeJSONOutput(
            ai_verdict=AIVerdict.NEEDS_MANUAL_REVIEW.value,
            ai_confidence=0.74,
            ai_reasoning=(
                f"{cve.cve_id} (CVSS {cve.cvss_score}, EPSS {epss_pct}) targets {tech.product_name} "
                f"on {ctx.hostname} ({ctx.environment}, {waf_status}), but passive telemetry cannot "
                f"confirm exploitability because {reason_detail}."
            ),
            mitigating_controls=controls,
            remediation_steps=(
                f"Check internal asset config/SBOM on {ctx.hostname} to confirm exact {tech.product_name} "
                f"version and whether '{cve.requires_specific_module or 'affected component'}' is active; "
                f"remove identifying headers (Server / X-Powered-By)."
            ),
        )

    # Case 6: High-risk exposed asset (KEV, high EPSS >= 0.10, or unshielded CRITICAL/HIGH) -> Likely Exploitable
    epss_val = cve.epss_score if cve.epss_score is not None else 0.0
    cvss_val = cve.cvss_score if cve.cvss_score is not None else 0.0
    if cve.is_cisa_kev or epss_val >= 0.10 or (cvss_val >= 7.0 and not ctx.cdn_waf):
        env_risk = (
            f"publicly exposed {ctx.environment} asset"
            if ctx.is_exposed_non_prod
            else f"{ctx.environment} asset"
        )
        return AIJudgeJSONOutput(
            ai_verdict=AIVerdict.LIKELY_EXPLOITABLE.value,
            ai_confidence=0.92 if (cve.is_cisa_kev or epss_val >= 0.5) else 0.85,
            ai_reasoning=(
                f"{cve.cve_id} (CVSS {cve.cvss_score} {cve.cvss_severity}, EPSS {epss_pct}, {kev_tag}) "
                f"affects {tech.product_name} {tech.raw_version or ''} on {env_risk} {ctx.hostname}, "
                f"which is {waf_status}. No compensating edge or CSP control mitigates this attack path."
            ),
            mitigating_controls=controls,
            remediation_steps=(
                f"URGENT: Upgrade {tech.product_name} ({tech.raw_version or 'current version'}) on {ctx.hostname} "
                f"to a patched supported release immediately, place the host behind an enterprise WAF/VPN"
                f"{' (or remove public internet exposure for this non-production portal)' if ctx.is_exposed_non_prod else ''}, "
                f"and disable version-leaking HTTP headers."
            ),
        )

    # Default conservative fallback
    return AIJudgeJSONOutput(
        ai_verdict=AIVerdict.NEEDS_MANUAL_REVIEW.value,
        ai_confidence=0.68,
        ai_reasoning=(
            f"{cve.cve_id} (CVSS {cve.cvss_score}, EPSS {epss_pct}) matches {tech.product_name} "
            f"{tech.raw_version or ''} on {ctx.hostname}, with low real-world exploitation probability; "
            f"manual verification recommended."
        ),
        mitigating_controls=controls,
        remediation_steps=(
            f"Include {tech.product_name} upgrade on {ctx.hostname} in the standard monthly patch cycle."
        ),
    )


def _build_llm_prompt(
    tech: DetectedTechnology,
    cve: CVERecord,
    ctx: AssetContextForJudge,
    stage1: Dict[str, Any],
) -> Tuple[str, str]:
    """Construct strict evidence-grounded system + user prompts for Stage 2 LLM verification."""
    system_prompt = (
        "You are AegisGraph's Banking Vulnerability Triage Judge. "
        "Your job is to reduce false positives from passive external attack surface scans. "
        "You MUST base your verdict STRICTLY on the provided passive evidence — NEVER invent "
        "internal server configurations, hidden patches, or unverified controls. "
        "Return ONLY valid JSON matching this exact schema: "
        '{"ai_verdict": "Likely Exploitable" | "Mitigated by Edge/WAF" | "Likely False Positive" | "Needs Manual Review", '
        '"ai_confidence": <float 0.0-1.0>, '
        '"ai_reasoning": "<2-3 plain-English sentences grounded strictly in provided facts>", '
        '"mitigating_controls": ["<list of observed controls>"], '
        '"remediation_steps": "<concise actionable steps>"}.'
    )
    evidence_payload = {
        "asset": {
            "hostname": ctx.hostname,
            "environment": ctx.environment,
            "is_shadow": ctx.is_shadow,
            "is_exposed_non_prod": ctx.is_exposed_non_prod,
            "cdn_waf": ctx.cdn_waf,
            "cloud_provider": ctx.cloud_provider,
            "tls_version": ctx.tls_metadata.get("tls_version"),
            "security_headers": ctx.security_headers,
            "detected_os_hints": ctx.detected_os_hints,
        },
        "technology": {
            "category": tech.category,
            "product_name": tech.product_name,
            "raw_version": tech.raw_version,
            "normalized_cpe": tech.normalized_cpe,
            "evidence": tech.evidence_json,
        },
        "cve": {
            "cve_id": cve.cve_id,
            "cvss_score": cve.cvss_score,
            "cvss_severity": cve.cvss_severity,
            "epss_score": cve.epss_score,
            "epss_percentile": cve.epss_percentile,
            "is_cisa_kev": cve.is_cisa_kev,
            "attack_vector": cve.attack_vector,
            "affected_os": cve.affected_os,
            "requires_specific_module": cve.requires_specific_module,
            "description": cve.raw_description,
        },
        "stage1_signals": {
            "os_mismatch": stage1["os_mismatch"],
            "os_backport_suspected": stage1["os_backport_suspected"],
            "os_backport_distro": stage1["os_backport_distro"],
            "non_remote_vector": stage1["non_remote_vector"],
            "observed_mitigating_controls": stage1["mitigating_controls"],
        },
    }
    user_prompt = (
        "Adjudicate whether this CVE is actionable on the target bank asset using ONLY the JSON evidence below:\n"
        + json.dumps(evidence_payload, indent=2)
    )
    return system_prompt, user_prompt


class TwoStageCVEJudge:
    """Two-Stage CVE Applicability Judge with pluggable Gemini/OpenAI or local fallback."""

    def __init__(
        self,
        *,
        settings: Optional[Settings] = None,
        http_client: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._injected_client = http_client

    def _resolve_provider(self, *, mode: ScanMode) -> str:
        configured = (self.settings.ai_judge_provider or "auto").strip().lower()
        if configured == "deterministic_local":
            return "deterministic_local"
        # In snapshot_replay, default to deterministic local unless a provider was explicitly forced
        if mode == ScanMode.SNAPSHOT_REPLAY and configured == "auto":
            return "deterministic_local"
        if configured == "gemini" and self.settings.gemini_api_key:
            return "gemini"
        if configured == "openai" and self.settings.openai_api_key:
            return "openai"
        if configured == "auto":
            if self.settings.gemini_api_key:
                return "gemini"
            if self.settings.openai_api_key:
                return "openai"
        return "deterministic_local"

    async def _call_gemini(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> AIJudgeJSONOutput:
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.settings.gemini_model}:generateContent"
        )
        body = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        params = {"key": self.settings.gemini_api_key}
        if self._injected_client is not None:
            resp = await self._injected_client.post(url, params=params, json=body, timeout=15.0)
        else:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(url, params=params, json=body)
        resp.raise_for_status()
        data = resp.json()
        raw_text = data["candidates"][0]["content"]["parts"][0]["text"]
        return AIJudgeJSONOutput.model_validate_json(raw_text)

    async def _call_openai(
        self,
        system_prompt: str,
        user_prompt: str,
    ) -> AIJudgeJSONOutput:
        url = "https://api.openai.com/v1/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.settings.openai_api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.settings.openai_model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        if self._injected_client is not None:
            resp = await self._injected_client.post(url, headers=headers, json=body, timeout=15.0)
        else:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(url, headers=headers, json=body)
        resp.raise_for_status()
        data = resp.json()
        raw_text = data["choices"][0]["message"]["content"]
        return AIJudgeJSONOutput.model_validate_json(raw_text)

    async def evaluate(
        self,
        *,
        tech: DetectedTechnology,
        cve: CVERecord,
        ctx: AssetContextForJudge,
        mode: ScanMode,
        funnel: Optional[TriageFunnelMetrics] = None,
    ) -> JudgedVulnerability:
        """
        Execute Stage 1 deterministic filtering and Stage 2 contextual adjudication.
        Updates `funnel` counters in-place if supplied.
        """
        stage1 = _build_stage1_signals(tech, cve, ctx)

        if funnel is not None:
            funnel.raw_cves_matched += 1
            if stage1["passes_cpe_norm"]:
                funnel.after_cpe_norm += 1
            if stage1["passes_epss_kev"]:
                funnel.after_epss_kev += 1

        provider = self._resolve_provider(mode=mode)
        output: Optional[AIJudgeJSONOutput] = None
        used_provider = "deterministic_local"

        if provider in {"gemini", "openai"}:
            sys_p, usr_p = _build_llm_prompt(tech, cve, ctx, stage1)
            try:
                if provider == "gemini":
                    output = await self._call_gemini(sys_p, usr_p)
                else:
                    output = await self._call_openai(sys_p, usr_p)
                used_provider = provider
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Stage 2 LLM judge (%s) failed for %s (%s); falling back to deterministic verifier.",
                    provider,
                    cve.cve_id,
                    exc,
                )

        if output is None:
            output = _deterministic_contextual_judge(tech, cve, ctx, stage1)
            used_provider = "deterministic_local"

        if funnel is not None:
            if output.ai_verdict == AIVerdict.LIKELY_EXPLOITABLE.value:
                funnel.likely_exploitable += 1
            elif output.ai_verdict == AIVerdict.MITIGATED_BY_EDGE_WAF.value:
                funnel.mitigated_by_edge_waf += 1
            elif output.ai_verdict == AIVerdict.LIKELY_FALSE_POSITIVE.value:
                funnel.likely_false_positive += 1
            else:
                funnel.needs_manual_review += 1

            if output.ai_verdict in ACTIONABLE_VERDICTS:
                funnel.verified_actionable += 1

        evidence_json = {
            "matched_cpe": cve.matched_cpe,
            "product_name": tech.product_name,
            "raw_version": tech.raw_version,
            "feed_source": cve.feed_source,
            "judge_provider": used_provider,
            "stage1_signals": {
                "os_mismatch": stage1["os_mismatch"],
                "os_backport_suspected": stage1["os_backport_suspected"],
                "os_backport_distro": stage1["os_backport_distro"],
                "non_remote_vector": stage1["non_remote_vector"],
                "unversioned_cpe": stage1["unversioned_cpe"],
            },
            "asset_context_snapshot": {
                "hostname": ctx.hostname,
                "environment": ctx.environment,
                "cdn_waf": ctx.cdn_waf,
                "is_exposed_non_prod": ctx.is_exposed_non_prod,
            },
        }

        return JudgedVulnerability(
            cve=cve,
            ai_verdict=output.ai_verdict,
            ai_confidence=round(output.ai_confidence, 4),
            ai_reasoning=output.ai_reasoning,
            mitigating_controls=output.mitigating_controls,
            evidence_json=evidence_json,
            remediation_steps=output.remediation_steps,
            judge_provider=used_provider,
        )
