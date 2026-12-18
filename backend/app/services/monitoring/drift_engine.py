"""
Continuous Monitoring & Scan-Diff Drift Engine (Phase 4 — Task 5).

Compares `current_scan` snapshots against `previous_scan` snapshots to produce
structured, auditable `drift_events` ("What Changed Since Last Scan"):
  - NEW_ASSET
  - NEW_SHADOW_ASSET
  - EXPOSED_NON_PROD
  - NEW_API
  - TECH_VERSION_DRIFT
  - NEW_CVE
  - CERT_EXPIRING (<30 days)
  - NEW_THIRD_PARTY
  - CSP_WEAKENED
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.asset_snapshot import AssetSnapshot
from app.models.drift_event import DriftEvent, DriftEventType, DriftSeverity
from app.models.scan import Scan, ScanStatus
from app.services.supply_chain.vendor_mapper import inspect_csp_script_strictness


def _extract_csp_from_snapshot(state: Dict[str, Any]) -> Optional[str]:
    http = state.get("http") or {}
    sec = {k.lower(): v for k, v in (http.get("security_headers") or {}).items()}
    return state.get("csp_header") or sec.get("content-security-policy")


def _extract_tech_map(state: Dict[str, Any]) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {}
    for item in state.get("technologies") or []:
        name = str(item.get("product_name") or "").strip()
        if name:
            out[name] = item.get("raw_version")
    return out


def _extract_api_set(state: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for item in state.get("apis") or []:
        url = str(item.get("endpoint_url") or "").strip()
        if url:
            out[url] = item
    return out


def _extract_cve_map(state: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for item in state.get("actionable_cves") or []:
        cid = str(item.get("cve_id") or "").strip()
        if cid:
            out[cid] = item
    return out


def _extract_tp_map(state: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for item in state.get("third_parties") or []:
        dom = str(item.get("domain") or "").strip().lower()
        if dom:
            out[dom] = item
    return out


def compute_snapshot_diffs(
    *,
    previous_by_host: Dict[str, Dict[str, Any]],
    current_by_host: Dict[str, Dict[str, Any]],
    cert_warning_days: int = 30,
    is_baseline_first_scan: bool = False,
) -> List[Dict[str, Any]]:
    """
    Pure deterministic diff comparing two scan snapshot maps (`hostname -> raw_state_json`).
    Returns a list of structured drift event payloads ready for DB persistence.
    """
    events: List[Dict[str, Any]] = []

    if is_baseline_first_scan:
        # On the very first scan, still surface immediate expiring-cert warnings (<30 days)
        for host, curr in sorted(current_by_host.items()):
            tls = curr.get("tls_metadata") or {}
            days_exp = tls.get("days_to_expiry")
            if isinstance(days_exp, (int, float)) and days_exp <= cert_warning_days:
                sev = DriftSeverity.CRITICAL.value if days_exp <= 7 else DriftSeverity.HIGH.value
                events.append(
                    {
                        "event_type": DriftEventType.CERT_EXPIRING.value,
                        "severity": sev,
                        "title": f"TLS certificate expiring soon on {host} ({int(days_exp)} days left)",
                        "before_json": {},
                        "after_json": {
                            "hostname": host,
                            "days_to_expiry": int(days_exp),
                            "not_after": tls.get("not_after"),
                            "issuer_org": tls.get("issuer_org"),
                        },
                    }
                )
        return events

    prev_hosts = set(previous_by_host.keys())
    curr_hosts = set(current_by_host.keys())

    # ------------------------------------------------------------------
    # 1. Newly Appeared Assets, Shadow Assets & Exposed Non-Prod Portals
    # ------------------------------------------------------------------
    for host in sorted(curr_hosts - prev_hosts):
        curr = current_by_host[host]
        is_shadow = bool(curr.get("is_shadow", False))
        is_non_prod = bool(curr.get("is_exposed_non_prod", False))
        env = curr.get("environment", "Unknown")

        if is_shadow:
            events.append(
                {
                    "event_type": DriftEventType.NEW_SHADOW_ASSET.value,
                    "severity": DriftSeverity.HIGH.value,
                    "title": f"New uninventoried Shadow Asset discovered: {host} ({env})",
                    "before_json": {"status": "not_observed"},
                    "after_json": {
                        "hostname": host,
                        "asset_type": curr.get("asset_type"),
                        "environment": env,
                        "is_shadow": True,
                        "ip_addresses": curr.get("ip_addresses") or [],
                    },
                }
            )
        else:
            events.append(
                {
                    "event_type": DriftEventType.NEW_ASSET.value,
                    "severity": DriftSeverity.INFO.value,
                    "title": f"New external asset discovered: {host} ({env})",
                    "before_json": {"status": "not_observed"},
                    "after_json": {
                        "hostname": host,
                        "asset_type": curr.get("asset_type"),
                        "environment": env,
                        "ip_addresses": curr.get("ip_addresses") or [],
                    },
                }
            )

        if is_non_prod:
            events.append(
                {
                    "event_type": DriftEventType.EXPOSED_NON_PROD.value,
                    "severity": DriftSeverity.CRITICAL.value if not curr.get("cdn_waf") else DriftSeverity.HIGH.value,
                    "title": f"Newly exposed {env} non-production asset reachable on internet: {host}",
                    "before_json": {"is_exposed_non_prod": False},
                    "after_json": {
                        "hostname": host,
                        "environment": env,
                        "cdn_waf": curr.get("cdn_waf"),
                        "ip_addresses": curr.get("ip_addresses") or [],
                    },
                }
            )

        # Also flag immediate APIs, CVEs, expiring certs & third parties on newly discovered hosts
        for url, api_meta in sorted(_extract_api_set(curr).items()):
            events.append(
                {
                    "event_type": DriftEventType.NEW_API.value,
                    "severity": (
                        DriftSeverity.HIGH.value
                        if api_meta.get("exposure_level") == "Internal-Leaked"
                        else DriftSeverity.MEDIUM.value
                    ),
                    "title": f"New API endpoint discovered on {host}: {url}",
                    "before_json": {},
                    "after_json": api_meta,
                }
            )

        tls = curr.get("tls_metadata") or {}
        days_exp = tls.get("days_to_expiry")
        if isinstance(days_exp, (int, float)) and days_exp <= cert_warning_days:
            events.append(
                {
                    "event_type": DriftEventType.CERT_EXPIRING.value,
                    "severity": DriftSeverity.HIGH.value,
                    "title": f"TLS certificate expiring soon on {host} ({int(days_exp)} days left)",
                    "before_json": {},
                    "after_json": {
                        "hostname": host,
                        "days_to_expiry": int(days_exp),
                        "not_after": tls.get("not_after"),
                    },
                }
            )

    # ------------------------------------------------------------------
    # 2. Existing Assets Observed in Both Scans — Deep Attribute Diffing
    # ------------------------------------------------------------------
    for host in sorted(curr_hosts & prev_hosts):
        prev = previous_by_host[host]
        curr = current_by_host[host]

        # Shadow status newly triggered
        if not prev.get("is_shadow") and curr.get("is_shadow"):
            events.append(
                {
                    "event_type": DriftEventType.NEW_SHADOW_ASSET.value,
                    "severity": DriftSeverity.HIGH.value,
                    "title": f"Asset {host} drifted out of CMDB inventory (now flagged as Shadow Asset)",
                    "before_json": {"is_shadow": False},
                    "after_json": {"is_shadow": True, "hostname": host},
                }
            )

        # Exposed Non-Prod newly triggered
        if not prev.get("is_exposed_non_prod") and curr.get("is_exposed_non_prod"):
            env = curr.get("environment", "Non-Prod")
            events.append(
                {
                    "event_type": DriftEventType.EXPOSED_NON_PROD.value,
                    "severity": DriftSeverity.CRITICAL.value if not curr.get("cdn_waf") else DriftSeverity.HIGH.value,
                    "title": f"Non-production ({env}) asset {host} became publicly exposed",
                    "before_json": {
                        "environment": prev.get("environment"),
                        "is_exposed_non_prod": False,
                    },
                    "after_json": {
                        "environment": env,
                        "is_exposed_non_prod": True,
                        "cdn_waf": curr.get("cdn_waf"),
                    },
                }
            )

        # New APIs on existing host
        prev_apis = _extract_api_set(prev)
        curr_apis = _extract_api_set(curr)
        for url in sorted(set(curr_apis.keys()) - set(prev_apis.keys())):
            api_meta = curr_apis[url]
            sev = (
                DriftSeverity.HIGH.value
                if api_meta.get("exposure_level") == "Internal-Leaked"
                or api_meta.get("is_shadow_api")
                else DriftSeverity.MEDIUM.value
            )
            events.append(
                {
                    "event_type": DriftEventType.NEW_API.value,
                    "severity": sev,
                    "title": f"New {'Shadow ' if api_meta.get('is_shadow_api') else ''}API detected on {host}: {url}",
                    "before_json": {"api_count": len(prev_apis)},
                    "after_json": {"hostname": host, **api_meta},
                }
            )

        # Technology Version Drift
        prev_techs = _extract_tech_map(prev)
        curr_techs = _extract_tech_map(curr)
        for prod, curr_ver in sorted(curr_techs.items()):
            prev_ver = prev_techs.get(prod)
            if prev_ver and curr_ver and prev_ver != curr_ver:
                events.append(
                    {
                        "event_type": DriftEventType.TECH_VERSION_DRIFT.value,
                        "severity": DriftSeverity.MEDIUM.value,
                        "title": f"Technology version drift on {host}: {prod} changed {prev_ver} -> {curr_ver}",
                        "before_json": {"hostname": host, "product_name": prod, "version": prev_ver},
                        "after_json": {"hostname": host, "product_name": prod, "version": curr_ver},
                    }
                )

        # New Verified / Actionable CVEs
        prev_cves = _extract_cve_map(prev)
        curr_cves = _extract_cve_map(curr)
        for cve_id in sorted(set(curr_cves.keys()) - set(prev_cves.keys())):
            cve_meta = curr_cves[cve_id]
            sev = (
                DriftSeverity.CRITICAL.value
                if cve_meta.get("is_cisa_kev") or cve_meta.get("ai_verdict") == "Likely Exploitable"
                else DriftSeverity.HIGH.value
            )
            events.append(
                {
                    "event_type": DriftEventType.NEW_CVE.value,
                    "severity": sev,
                    "title": f"New actionable CVE on {host}: {cve_id} ({cve_meta.get('ai_verdict')})",
                    "before_json": {"present": False},
                    "after_json": {"hostname": host, **cve_meta},
                }
            )

        # TLS Certificate Expiry Warning (<30 days)
        prev_days = (prev.get("tls_metadata") or {}).get("days_to_expiry")
        curr_tls = curr.get("tls_metadata") or {}
        curr_days = curr_tls.get("days_to_expiry")
        if isinstance(curr_days, (int, float)) and curr_days <= cert_warning_days:
            crossed_threshold = (
                not isinstance(prev_days, (int, float))
                or prev_days > cert_warning_days
                or curr_days < prev_days
            )
            if crossed_threshold:
                sev = DriftSeverity.CRITICAL.value if curr_days <= 7 else DriftSeverity.HIGH.value
                events.append(
                    {
                        "event_type": DriftEventType.CERT_EXPIRING.value,
                        "severity": sev,
                        "title": f"TLS certificate expiring soon on {host} ({int(curr_days)} days remaining)",
                        "before_json": {"days_to_expiry": prev_days},
                        "after_json": {
                            "hostname": host,
                            "days_to_expiry": int(curr_days),
                            "not_after": curr_tls.get("not_after"),
                        },
                    }
                )

        # Newly Injected 3rd-Party / 4th-Party Scripts or Vendors
        prev_tps = _extract_tp_map(prev)
        curr_tps = _extract_tp_map(curr)
        for domain in sorted(set(curr_tps.keys()) - set(prev_tps.keys())):
            tp_meta = curr_tps[domain]
            sev = (
                DriftSeverity.HIGH.value
                if curr.get("environment") == "Production"
                else DriftSeverity.MEDIUM.value
            )
            events.append(
                {
                    "event_type": DriftEventType.NEW_THIRD_PARTY.value,
                    "severity": sev,
                    "title": (
                        f"New {tp_meta.get('tier', '3rd-Party')} dependency injected on {host}: "
                        f"{tp_meta.get('vendor_name', domain)} ({domain})"
                    ),
                    "before_json": {"domain": domain, "present": False},
                    "after_json": {"hostname": host, **tp_meta},
                }
            )

        # CSP Weakening Detection (removed OR newly introduced unsafe-inline/unsafe-eval/*)
        prev_csp = _extract_csp_from_snapshot(prev)
        curr_csp = _extract_csp_from_snapshot(curr)
        prev_strict = inspect_csp_script_strictness(prev_csp)
        curr_strict = inspect_csp_script_strictness(curr_csp)
        csp_removed = prev_strict["has_csp"] and not curr_strict["has_csp"]
        new_csp_issues = set(curr_strict["issues"]) - set(prev_strict["issues"])
        if csp_removed or (curr_strict["has_csp"] and new_csp_issues):
            events.append(
                {
                    "event_type": DriftEventType.CSP_WEAKENED.value,
                    "severity": DriftSeverity.HIGH.value,
                    "title": (
                        f"Content-Security-Policy removed on {host}"
                        if csp_removed
                        else f"Content-Security-Policy weakened on {host}: {', '.join(sorted(new_csp_issues))}"
                    ),
                    "before_json": {
                        "csp_header": prev_csp,
                        "issues": prev_strict["issues"],
                    },
                    "after_json": {
                        "hostname": host,
                        "csp_header": curr_csp,
                        "issues": curr_strict["issues"],
                    },
                }
            )

    return events


class DriftEngine:
    """Persists scan-over-scan drift events by diffing PostgreSQL `asset_snapshots`."""

    def __init__(self, db: AsyncSession, *, cert_warning_days: int = 30) -> None:
        self.db = db
        self.cert_warning_days = cert_warning_days

    async def _load_scan_snapshots(self, scan_id: str) -> Dict[str, Dict[str, Any]]:
        snaps = (
            await self.db.execute(
                select(AssetSnapshot).where(AssetSnapshot.scan_id == scan_id)
            )
        ).scalars().all()
        by_host: Dict[str, Dict[str, Any]] = {}
        for snap in snaps:
            state = snap.raw_state_json or {}
            host = str(state.get("hostname") or "").strip().lower()
            if host:
                by_host[host] = state
        return by_host

    async def detect_and_store_drift(
        self,
        *,
        org_id: str,
        current_scan_id: str,
        previous_scan_id: Optional[str] = None,
    ) -> Tuple[Optional[str], List[DriftEvent]]:
        """
        Compare `current_scan_id` against `previous_scan_id` (auto-selecting the
        immediately prior completed scan if omitted) and persist DriftEvent rows.
        """
        curr_scan = (
            await self.db.execute(select(Scan).where(Scan.id == current_scan_id))
        ).scalar_one_or_none()
        if curr_scan is None:
            raise LookupError(f"Scan '{current_scan_id}' not found.")

        resolved_prev_id = previous_scan_id
        if resolved_prev_id is None:
            prev_stmt = (
                select(Scan)
                .where(
                    Scan.org_id == org_id,
                    Scan.id != current_scan_id,
                    Scan.status == ScanStatus.COMPLETED.value,
                    Scan.started_at <= curr_scan.started_at,
                )
                .order_by(Scan.started_at.desc())
                .limit(1)
            )
            prev_scan = (await self.db.execute(prev_stmt)).scalar_one_or_none()
            resolved_prev_id = prev_scan.id if prev_scan is not None else None

        current_map = await self._load_scan_snapshots(current_scan_id)
        previous_map = (
            await self._load_scan_snapshots(resolved_prev_id)
            if resolved_prev_id is not None
            else {}
        )

        # Idempotent replace if diff is re-run for the exact same current_scan_id
        await self.db.execute(
            delete(DriftEvent).where(
                DriftEvent.org_id == org_id,
                DriftEvent.current_scan_id == current_scan_id,
            )
        )

        raw_events = compute_snapshot_diffs(
            previous_by_host=previous_map,
            current_by_host=current_map,
            cert_warning_days=self.cert_warning_days,
            is_baseline_first_scan=(resolved_prev_id is None),
        )

        now = datetime.now(timezone.utc)
        persisted: List[DriftEvent] = []
        for ev in raw_events:
            row = DriftEvent(
                org_id=org_id,
                previous_scan_id=resolved_prev_id,
                current_scan_id=current_scan_id,
                event_type=ev["event_type"],
                severity=ev["severity"],
                title=ev["title"],
                before_json=ev["before_json"],
                after_json=ev["after_json"],
                detected_at=now,
            )
            self.db.add(row)
            persisted.append(row)

        await self.db.flush()
        return resolved_prev_id, persisted
