"""
Threat Intelligence Enrichment Service (NVD API 2.0 + FIRST EPSS + CISA KEV).

Features:
  - Free public threat feeds (₹0 cost, optional NVD API key for higher limits)
  - Local Redis + in-memory/JSON caching so repeated scans are fast and rate-limit safe
  - Deterministic offline fallback dataset (`backend/app/fixtures/threat_intel_fallback.json`)
    used in `snapshot_replay` mode and automatically if NVD throttles or is offline
"""

from __future__ import annotations

import json
import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import httpx

from app.core.config import Settings, get_settings
from app.core.guardrails import ScanMode
from app.services.tech_cve.types import CVERecord

logger = logging.getLogger(__name__)

_FIXTURE_PATH = (
    Path(__file__).resolve().parents[2] / "fixtures" / "threat_intel_fallback.json"
)


class _HybridCache:
    """Fast local in-memory cache with optional Redis backing (graceful fallback if unavailable)."""

    def __init__(self, redis_url: Optional[str] = None, ttl_seconds: int = 86400) -> None:
        self.ttl_seconds = ttl_seconds
        self._mem: Dict[str, Tuple[float, Any]] = {}
        self._redis_url = redis_url
        self._redis_client: Any = None
        self._redis_disabled = False

    async def _get_redis(self) -> Any:
        if self._redis_disabled or not self._redis_url:
            return None
        if self._redis_client is None:
            try:
                import redis.asyncio as aioredis

                client = aioredis.from_url(
                    self._redis_url,
                    decode_responses=True,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                )
                await client.ping()
                self._redis_client = client
            except Exception:  # noqa: BLE001
                self._redis_disabled = True
                return None
        return self._redis_client

    async def get(self, key: str) -> Optional[Any]:
        now = time.monotonic()
        entry = self._mem.get(key)
        if entry is not None:
            exp, value = entry
            if now < exp:
                return value
            self._mem.pop(key, None)

        r = await self._get_redis()
        if r is not None:
            try:
                raw = await r.get(key)
                if raw is not None:
                    val = json.loads(raw)
                    self._mem[key] = (now + self.ttl_seconds, val)
                    return val
            except Exception:  # noqa: BLE001
                self._redis_disabled = True
        return None

    async def set(self, key: str, value: Any) -> None:
        self._mem[key] = (time.monotonic() + self.ttl_seconds, value)
        r = await self._get_redis()
        if r is not None:
            try:
                await r.set(key, json.dumps(value), ex=self.ttl_seconds)
            except Exception:  # noqa: BLE001
                self._redis_disabled = True


def _load_offline_catalog() -> Dict[str, Any]:
    if not _FIXTURE_PATH.exists():
        return {"cisa_kev_cves": [], "cves_by_cpe": {}}
    return json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))


def _infer_cve_heuristics(description: str) -> Dict[str, Any]:
    """Derive lightweight contextual flags from NVD description text for Stage 1/2."""
    lower = description.lower()
    waf_mitigable = any(
        kw in lower
        for kw in (
            "request smuggling",
            "cross-site scripting",
            "xss",
            "sql injection",
            "open redirect",
            "rapid reset",
            "http/2",
            "path traversal",
            "argument injection",
        )
    )
    os_backport_applicable = any(
        kw in lower for kw in ("backport", "ubuntu", "debian", "usn-", "dsa-")
    )
    affected_os = (
        "Windows"
        if ("on windows" in lower or "microsoft windows" in lower) and "linux" not in lower
        else None
    )
    return {
        "waf_mitigable": waf_mitigable,
        "os_backport_applicable": os_backport_applicable,
        "affected_os": affected_os,
    }


def _parse_nvd_response(payload: Dict[str, Any], matched_cpe: str) -> List[CVERecord]:
    """Parse NVD API 2.0 JSON payload into normalized CVERecord objects."""
    records: List[CVERecord] = []
    for item in payload.get("vulnerabilities", [])[:25]:
        cve_obj = item.get("cve") or {}
        cve_id = str(cve_obj.get("id") or "").strip()
        if not cve_id:
            continue

        # English description
        desc = ""
        for d in cve_obj.get("descriptions") or []:
            if d.get("lang") == "en":
                desc = str(d.get("value") or "")
                break

        # Extract CVSS v3.1 > v3.0 > v2 score, severity, and attack vector
        metrics = cve_obj.get("metrics") or {}
        cvss_score: Optional[float] = None
        cvss_severity: Optional[str] = None
        attack_vector: Optional[str] = None
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            metric_list = metrics.get(key)
            if isinstance(metric_list, list) and metric_list:
                cvss_data = metric_list[0].get("cvssData") or {}
                cvss_score = cvss_data.get("baseScore")
                cvss_severity = (
                    cvss_data.get("baseSeverity") or metric_list[0].get("baseSeverity")
                )
                attack_vector = cvss_data.get("attackVector") or cvss_data.get("accessVector")
                break

        heuristics = _infer_cve_heuristics(desc)
        records.append(
            CVERecord(
                cve_id=cve_id,
                cvss_score=float(cvss_score) if cvss_score is not None else None,
                cvss_severity=str(cvss_severity).upper() if cvss_severity else None,
                epss_score=None,
                epss_percentile=None,
                is_cisa_kev=False,
                raw_description=desc,
                matched_cpe=matched_cpe,
                attack_vector=str(attack_vector).upper() if attack_vector else None,
                waf_mitigable=heuristics["waf_mitigable"],
                os_backport_applicable=heuristics["os_backport_applicable"],
                affected_os=heuristics["affected_os"],
                feed_source="nvd_api_v2",
            )
        )
    return records


class ThreatFeedService:
    """Queries and caches NVD API 2.0, FIRST EPSS, and CISA KEV catalogs."""

    def __init__(
        self,
        *,
        settings: Optional[Settings] = None,
        http_client: Optional[httpx.AsyncClient] = None,
        use_redis: bool = True,
    ) -> None:
        self.settings = settings or get_settings()
        self._injected_client = http_client
        self._cache = _HybridCache(
            redis_url=self.settings.redis_url if use_redis else None,
            ttl_seconds=self.settings.threat_feed_cache_ttl_seconds,
        )
        self._offline_catalog = _load_offline_catalog()

    def get_naive_banner_noise_counts(self, cpe_uri: str) -> Tuple[int, int]:
        """
        Return (naive_raw_keyword_matches, after_cpe_norm_matches) representing
        the raw unpinned NVD banner noise eliminated prior to Stage 2 AI triage.
        """
        noise_map = self._offline_catalog.get("naive_banner_noise_by_cpe") or {}
        entry = noise_map.get(cpe_uri)
        if isinstance(entry, dict):
            return (
                int(entry.get("raw_keyword_matches", 0)),
                int(entry.get("after_cpe_norm_matches", 0)),
            )
        return (0, 0)

    def _lookup_offline_cves(self, cpe_uri: str) -> List[CVERecord]:
        cves_map = self._offline_catalog.get("cves_by_cpe") or {}
        kev_set = set(self._offline_catalog.get("cisa_kev_cves") or [])
        raw_rows = cves_map.get(cpe_uri, [])

        # Also check wildcard version CPE fallback if exact version didn't match
        if not raw_rows and cpe_uri.startswith("cpe:2.3:"):
            parts = cpe_uri.split(":")
            if len(parts) >= 6:
                parts[5] = "*"
                wildcard_cpe = ":".join(parts)
                raw_rows = cves_map.get(wildcard_cpe, [])

        results: List[CVERecord] = []
        for row in raw_rows:
            cve_id = row["cve_id"]
            results.append(
                CVERecord(
                    cve_id=cve_id,
                    cvss_score=row.get("cvss_score"),
                    cvss_severity=row.get("cvss_severity"),
                    epss_score=row.get("epss_score"),
                    epss_percentile=row.get("epss_percentile"),
                    is_cisa_kev=bool(row.get("is_cisa_kev") or (cve_id in kev_set)),
                    raw_description=row.get("raw_description", ""),
                    matched_cpe=cpe_uri,
                    attack_vector=row.get("attack_vector"),
                    waf_mitigable=bool(row.get("waf_mitigable", False)),
                    os_backport_applicable=bool(row.get("os_backport_applicable", False)),
                    requires_specific_module=row.get("requires_specific_module"),
                    affected_os=row.get("affected_os"),
                    feed_source="offline_fallback",
                )
            )
        return results

    async def fetch_cisa_kev_set(self, *, mode: ScanMode) -> Set[str]:
        """Fetch and cache the CISA Known Exploited Vulnerabilities (KEV) CVE ID set."""
        offline_kev = set(self._offline_catalog.get("cisa_kev_cves") or [])
        if mode == ScanMode.SNAPSHOT_REPLAY:
            return offline_kev

        cache_key = "aegisgraph:cisa_kev_set"
        cached = await self._cache.get(cache_key)
        if isinstance(cached, list):
            return set(cached)

        try:
            if self._injected_client is not None:
                resp = await self._injected_client.get(
                    self.settings.cisa_kev_url,
                    headers={"User-Agent": self.settings.user_agent},
                    timeout=self.settings.http_timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.settings.http_timeout_seconds
                ) as client:
                    resp = await client.get(
                        self.settings.cisa_kev_url,
                        headers={"User-Agent": self.settings.user_agent},
                    )
            if resp.status_code == 200:
                data = resp.json()
                cve_ids = sorted(
                    {
                        str(v.get("cveID")).strip()
                        for v in (data.get("vulnerabilities") or [])
                        if v.get("cveID")
                    }
                )
                await self._cache.set(cache_key, cve_ids)
                return set(cve_ids)
        except Exception as exc:  # noqa: BLE001
            logger.warning("CISA KEV live fetch failed (using offline fallback): %s", exc)

        return offline_kev

    async def fetch_epss_scores(
        self,
        cve_ids: Sequence[str],
        *,
        mode: ScanMode,
    ) -> Dict[str, Tuple[float, float]]:
        """Batch-query FIRST EPSS API returning {cve_id: (epss_score, percentile)}."""
        if not cve_ids:
            return {}

        if mode == ScanMode.SNAPSHOT_REPLAY:
            # Build map from offline catalog
            out: Dict[str, Tuple[float, float]] = {}
            for rows in (self._offline_catalog.get("cves_by_cpe") or {}).values():
                for row in rows:
                    if row["cve_id"] in cve_ids and row.get("epss_score") is not None:
                        out[row["cve_id"]] = (
                            float(row["epss_score"]),
                            float(row.get("epss_percentile") or 0.0),
                        )
            return out

        result: Dict[str, Tuple[float, float]] = {}
        missing: List[str] = []
        for cid in cve_ids:
            cached = await self._cache.get(f"aegisgraph:epss:{cid}")
            if isinstance(cached, list) and len(cached) == 2:
                result[cid] = (float(cached[0]), float(cached[1]))
            else:
                missing.append(cid)

        if not missing:
            return result

        try:
            params = {"cve": ",".join(missing[:50])}
            if self._injected_client is not None:
                resp = await self._injected_client.get(
                    self.settings.epss_api_base_url,
                    params=params,
                    headers={"User-Agent": self.settings.user_agent},
                    timeout=self.settings.http_timeout_seconds,
                )
            else:
                async with httpx.AsyncClient(
                    timeout=self.settings.http_timeout_seconds
                ) as client:
                    resp = await client.get(
                        self.settings.epss_api_base_url,
                        params=params,
                        headers={"User-Agent": self.settings.user_agent},
                    )
            if resp.status_code == 200:
                payload = resp.json()
                for entry in payload.get("data") or []:
                    cid = str(entry.get("cve") or "").strip()
                    if cid and entry.get("epss") is not None:
                        score = round(float(entry["epss"]), 5)
                        pct = round(float(entry.get("percentile") or 0.0), 5)
                        result[cid] = (score, pct)
                        await self._cache.set(f"aegisgraph:epss:{cid}", [score, pct])
        except Exception as exc:  # noqa: BLE001
            logger.warning("FIRST EPSS fetch failed: %s", exc)

        return result

    async def lookup_cves_for_cpe(
        self,
        cpe_uri: str,
        *,
        mode: ScanMode,
    ) -> List[CVERecord]:
        """
        Look up CVEs for a normalized CPE 2.3 string and enrich them with
        FIRST EPSS probabilities and CISA KEV flags.
        """
        if not cpe_uri:
            return []

        if mode == ScanMode.SNAPSHOT_REPLAY:
            return self._lookup_offline_cves(cpe_uri)

        cache_key = f"aegisgraph:nvd:{cpe_uri}"
        cached = await self._cache.get(cache_key)
        records: List[CVERecord] = []

        if isinstance(cached, list):
            records = [CVERecord(**row) for row in cached]
        else:
            headers = {"User-Agent": self.settings.user_agent}
            if self.settings.nvd_api_key:
                headers["apiKey"] = self.settings.nvd_api_key
            params = {"cpeName": cpe_uri, "resultsPerPage": 20}
            try:
                if self._injected_client is not None:
                    resp = await self._injected_client.get(
                        self.settings.nvd_api_base_url,
                        params=params,
                        headers=headers,
                        timeout=self.settings.http_timeout_seconds,
                    )
                else:
                    async with httpx.AsyncClient(
                        timeout=self.settings.http_timeout_seconds
                    ) as client:
                        resp = await client.get(
                            self.settings.nvd_api_base_url,
                            params=params,
                            headers=headers,
                        )
                if resp.status_code == 200:
                    records = _parse_nvd_response(resp.json(), matched_cpe=cpe_uri)
                else:
                    logger.warning(
                        "NVD API returned HTTP %s for %s; falling back to offline catalog.",
                        resp.status_code,
                        cpe_uri,
                    )
                    records = self._lookup_offline_cves(cpe_uri)
            except Exception as exc:  # noqa: BLE001
                logger.warning("NVD API call failed for %s (%s); using offline fallback.", cpe_uri, exc)
                records = self._lookup_offline_cves(cpe_uri)

            # Enrich live NVD results with FIRST EPSS & CISA KEV
            if records:
                kev_set = await self.fetch_cisa_kev_set(mode=mode)
                epss_map = await self.fetch_epss_scores([r.cve_id for r in records], mode=mode)
                for rec in records:
                    if rec.cve_id in kev_set:
                        rec.is_cisa_kev = True
                    if rec.cve_id in epss_map:
                        rec.epss_score, rec.epss_percentile = epss_map[rec.cve_id]

            await self._cache.set(cache_key, [r.__dict__ for r in records])

        return records
