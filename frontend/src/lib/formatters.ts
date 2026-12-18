import type {
  APIItem,
  Organization,
  ScanMode,
  ScanRecord,
  ThirdPartyVendor,
} from "@/types/aegis";

export const NOT_AVAILABLE = "Not available";

/**
 * Returns true only for finite real numbers (rejects null, undefined, NaN, Infinity, -Infinity).
 */
export function isValidNumber(value: unknown): value is number {
  return typeof value === "number" && Number.isFinite(value);
}

/**
 * Normalizes JavaScript negative zero (-0) to +0.
 */
export function normalizeZero(value: number): number {
  return Object.is(value, -0) || Math.abs(value) < 1e-9 ? 0 : value;
}

/**
 * Formats a plain finite number with fixed decimals, returning "Not available" if invalid.
 */
export function formatFixed(value: unknown, decimals = 1): string {
  if (!isValidNumber(value)) return NOT_AVAILABLE;
  const cleaned = normalizeZero(Number(value.toFixed(decimals)));
  return cleaned.toFixed(decimals);
}

/**
 * Formats an integer count safely, returning "Not available" if invalid.
 */
export function formatCount(value: unknown): string {
  if (!isValidNumber(value)) return NOT_AVAILABLE;
  return String(Math.round(normalizeZero(value)));
}

/**
 * Formats a ratio (0..1) or already-scaled percentage (0..100) safely without "-0.0%" or "NaN%".
 */
export function formatPercent(
  value: unknown,
  opts: { isRatio?: boolean; decimals?: number; signed?: boolean } = {}
): string {
  const { isRatio = false, decimals = 0, signed = false } = opts;
  if (!isValidNumber(value)) return NOT_AVAILABLE;
  const raw = isRatio ? value * 100 : value;
  const rounded = normalizeZero(Number(raw.toFixed(decimals)));
  if (rounded === 0) {
    return `${(0).toFixed(decimals)}%`;
  }
  const sign = signed && rounded > 0 ? "+" : "";
  return `${sign}${rounded.toFixed(decimals)}%`;
}

/**
 * Formats a positive noise-reduction percentage ONLY when raw > 0 and reduction > 0.
 * Never outputs "-0.0%" or unsupported reduction claims.
 */
export function formatReductionPercent(
  rawCount: unknown,
  eliminatedCount: unknown,
  decimals = 1
): string | null {
  if (!isValidNumber(rawCount) || !isValidNumber(eliminatedCount)) return null;
  if (rawCount <= 0 || eliminatedCount <= 0) return null;
  const pct = normalizeZero(Number(((eliminatedCount / rawCount) * 100).toFixed(decimals)));
  if (pct <= 0) return null;
  return `-${pct.toFixed(decimals)}%`;
}

/**
 * Calculates triage completion percentage dynamically from actual vulnerability records:
 *   ((Total Findings - Manual Review Findings) / Total Findings) * 100
 * Kept strictly separate from raw-banner false-positive reduction.
 * Never produces -0.0%, NaN, Infinity, or out-of-range values.
 */
export function calculateTriageCompletionPercent(
  totalFindings: unknown,
  manualReviewCount: unknown,
  decimals = 1
): { value: number; formatted: string; triagedCount: number } | null {
  if (!isValidNumber(totalFindings) || !isValidNumber(manualReviewCount)) return null;
  if (totalFindings <= 0 || manualReviewCount < 0) return null;
  const safeManual = Math.min(manualReviewCount, totalFindings);
  const triagedCount = totalFindings - safeManual;
  const rawPct = (triagedCount / totalFindings) * 100;
  if (!Number.isFinite(rawPct)) return null;
  const clamped = Math.min(100, Math.max(0, rawPct));
  const rounded = normalizeZero(Number(clamped.toFixed(decimals)));
  return {
    value: rounded,
    formatted: `${rounded.toFixed(decimals)}%`,
    triagedCount,
  };
}

/**
 * Consistent, validated date-time formatter: "Dec 18, 2026 · 14:32"
 * Returns "Not available" for null, undefined, or unparseable timestamps.
 */
export function formatDateTime(iso: unknown): string {
  if (typeof iso !== "string" || !iso.trim()) return NOT_AVAILABLE;
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return NOT_AVAILABLE;
  const datePart = dt.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    year: "numeric",
  });
  const timePart = dt.toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  return `${datePart} · ${timePart}`;
}

/**
 * Compact timestamp for dense timelines & chart tooltips: "Dec 18 · 14:32"
 */
export function formatShortDateTime(iso: unknown): string {
  if (typeof iso !== "string" || !iso.trim()) return NOT_AVAILABLE;
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return NOT_AVAILABLE;
  const datePart = dt.toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
  });
  const timePart = dt.toLocaleTimeString("en-US", {
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  return `${datePart} · ${timePart}`;
}

/**
 * Safe text fallback that never renders "null", "undefined", or blank strings.
 */
export function formatText(value: unknown, fallback = NOT_AVAILABLE): string {
  if (value === null || value === undefined) return fallback;
  const s = String(value).trim();
  if (!s || s === "null" || s === "undefined") return fallback;
  return s;
}

export type DataSourceKind = "synthetic_demo" | "live_passive" | "imported";

export interface DataSourceInfo {
  kind: DataSourceKind;
  label: string;
  shortLabel: string;
  description: string;
}

/**
 * Explicitly classifies whether the currently displayed records come from
 * Synthetic Demo snapshots, Live Passive OSINT scans, or Imported/registered scope.
 */
export function classifyDataSource(
  org: Organization | null,
  latestScan: ScanRecord | null,
  scanMode: ScanMode
): DataSourceInfo {
  const isSandboxDomain = Boolean(
    org?.primary_domains?.some((d) => d.includes("sandbox.local") || d.includes("demo"))
  );

  if (latestScan) {
    if (latestScan.mode === "snapshot_replay" || isSandboxDomain) {
      return {
        kind: "synthetic_demo",
        label: "Synthetic Demo Data",
        shortLabel: "SYNTHETIC DEMO",
        description: "Offline deterministic banking sandbox fixture (no external targets contacted).",
      };
    }
    return {
      kind: "live_passive",
      label: "Live Passive Data",
      shortLabel: "LIVE PASSIVE",
      description: "Passive OSINT telemetry collected within authorized target allowlist.",
    };
  }

  if (org && (org.known_inventory?.length || 0) > 0 && !isSandboxDomain) {
    return {
      kind: "imported",
      label: "Imported Scope",
      shortLabel: "IMPORTED RECORDS",
      description: "Registered organization scope & CMDB inventory awaiting passive scan.",
    };
  }

  if (scanMode === "live_passive" && !isSandboxDomain) {
    return {
      kind: "live_passive",
      label: "Live Passive Mode",
      shortLabel: "LIVE PASSIVE",
      description: "Configured for authorized live passive collection.",
    };
  }

  return {
    kind: "synthetic_demo",
    label: "Synthetic Demo Mode",
    shortLabel: "SYNTHETIC DEMO",
    description: "Offline deterministic banking sandbox mode.",
  };
}

export interface GroupedSupplyChainVendor {
  key: string;
  vendor_name: string;
  tier: string;
  category: string;
  maxRiskScore: number;
  primaryVendor: ThirdPartyVendor;
  endpoints: ThirdPartyVendor[];
  impactedAssets: string[];
  riskFactors: ThirdPartyVendor["risk_factors_json"];
  scriptTags: Array<{ html_tag?: string; asset?: string }>;
  missingSri: boolean;
  permissiveCsp: boolean;
}

/**
 * Shared vendor grouping helper used on BOTH `/` and `/supply-chain` so vendor
 * totals, 3rd-party / 4th-party counts, and Missing SRI counts match 100% across pages.
 */
export function groupThirdPartyVendors(vendors: ThirdPartyVendor[]): GroupedSupplyChainVendor[] {
  const map = new Map<string, ThirdPartyVendor[]>();
  for (const v of vendors) {
    const key = `${v.vendor_name.trim().toLowerCase()}::${v.tier}`;
    const list = map.get(key);
    if (list) list.push(v);
    else map.set(key, [v]);
  }

  const groups: GroupedSupplyChainVendor[] = [];
  for (const [key, members] of map.entries()) {
    const sortedMembers = [...members].sort((a, b) => {
      const aRisk = isValidNumber(a.risk_score) ? a.risk_score : 0;
      const bRisk = isValidNumber(b.risk_score) ? b.risk_score : 0;
      if (bRisk !== aRisk) return bRisk - aRisk;
      const aImp = ((a.evidence_json?.impacted_bank_assets as string[]) || []).length;
      const bImp = ((b.evidence_json?.impacted_bank_assets as string[]) || []).length;
      if (bImp !== aImp) return bImp - aImp;
      return a.domain.localeCompare(b.domain);
    });
    const primary = sortedMembers[0];

    const impactedSet = new Set<string>();
    const factorMap = new Map<string, ThirdPartyVendor["risk_factors_json"][number]>();
    const scriptTagMap = new Map<string, { html_tag?: string; asset?: string }>();

    for (const m of sortedMembers) {
      const assets = (m.evidence_json?.impacted_bank_assets as string[]) || [];
      for (const host of assets) impactedSet.add(host);

      for (const rf of m.risk_factors_json || []) {
        const rfKey = `${rf.code}::${rf.detail}`;
        if (!factorMap.has(rfKey)) factorMap.set(rfKey, rf);
      }

      const tags =
        (m.evidence_json?.script_tags as Array<{ html_tag?: string; asset?: string }>) || [];
      for (const t of tags) {
        const tKey = `${t.asset || ""}::${t.html_tag || ""}`;
        if (!scriptTagMap.has(tKey)) scriptTagMap.set(tKey, t);
      }
    }

    const riskFactors = Array.from(factorMap.values());
    const codes = new Set(riskFactors.map((f) => f.code));

    groups.push({
      key,
      vendor_name: primary.vendor_name,
      tier: primary.tier,
      category: primary.category,
      maxRiskScore: isValidNumber(primary.risk_score) ? primary.risk_score : 0,
      primaryVendor: primary,
      endpoints: sortedMembers,
      impactedAssets: Array.from(impactedSet).sort(),
      riskFactors,
      scriptTags: Array.from(scriptTagMap.values()),
      missingSri: codes.has("MISSING_SRI_HASH"),
      permissiveCsp: codes.has("PERMISSIVE_CSP_SCRIPT_SRC"),
    });
  }

  groups.sort((a, b) => {
    if (b.maxRiskScore !== a.maxRiskScore) return b.maxRiskScore - a.maxRiskScore;
    if (b.impactedAssets.length !== a.impactedAssets.length) {
      return b.impactedAssets.length - a.impactedAssets.length;
    }
    return a.vendor_name.localeCompare(b.vendor_name);
  });

  return groups;
}

export interface GroupedApiEndpoint {
  key: string;
  primary: APIItem;
  records: APIItem[];
  discoverySources: string[];
  maxConfidence: number;
  latestSeen: string;
}

/**
 * Shared non-destructive API grouping helper used on BOTH `/` and `/apis`.
 * Groups identical endpoint records (same protocol, URL, HTTP method if present,
 * version, auth mechanism, exposure level, and shadow status) while preserving
 * EVERY distinct variation and ALL original evidence records for inspection.
 */
export function groupApiEndpoints(apis: APIItem[]): GroupedApiEndpoint[] {
  const map = new Map<string, APIItem[]>();

  for (const api of apis) {
    const method = String(
      api.evidence_json?.http_method || api.evidence_json?.method || ""
    )
      .trim()
      .toUpperCase();
    const key = [
      api.protocol.trim().toUpperCase(),
      method,
      api.endpoint_url.trim().toLowerCase(),
      (api.api_version || "").trim().toLowerCase(),
      (api.auth_mechanism || "").trim().toLowerCase(),
      (api.exposure_level || "").trim().toLowerCase(),
      String(Boolean(api.is_shadow_api)),
    ].join("::");

    const list = map.get(key);
    if (list) list.push(api);
    else map.set(key, [api]);
  }

  const groups: GroupedApiEndpoint[] = [];
  for (const [key, members] of map.entries()) {
    const sorted = [...members].sort((a, b) => {
      const confDiff = (b.confidence_score ?? 0) - (a.confidence_score ?? 0);
      if (confDiff !== 0) return confDiff;
      return new Date(b.last_seen).getTime() - new Date(a.last_seen).getTime();
    });
    const primary = sorted[0];
    const sourceSet = new Set<string>();
    let maxConfidence = 0;
    let latestSeen = primary.last_seen;

    for (const m of sorted) {
      if (m.discovery_source) sourceSet.add(m.discovery_source);
      if (isValidNumber(m.confidence_score) && m.confidence_score > maxConfidence) {
        maxConfidence = m.confidence_score;
      }
      if (new Date(m.last_seen).getTime() > new Date(latestSeen).getTime()) {
        latestSeen = m.last_seen;
      }
    }

    groups.push({
      key,
      primary,
      records: sorted,
      discoverySources: Array.from(sourceSet),
      maxConfidence,
      latestSeen,
    });
  }

  return groups;
}
