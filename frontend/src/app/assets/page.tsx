"use client";

import React, { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  Plus,
  Minus,
  Search,
  ShieldCheck,
  AlertTriangle,
  RotateCcw,
  RefreshCw,
} from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import {
  classifyDataSource,
  formatPercent,
  formatText,
  isValidNumber,
  NOT_AVAILABLE,
} from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type { AssetItem } from "@/types/aegis";

const ENVIRONMENTS = ["All", "Production", "UAT", "QA", "Development", "Testing", "Sandbox"];

function AssetsWorkspaceInner() {
  const searchParams = useSearchParams();
  const initialShadow = searchParams.get("shadow") === "true";
  const initialExposed = searchParams.get("exposed") === "true";

  const { loadingInit, backendOnline, selectedOrg, latestScan, scanMode, refreshToken, openEvidence } =
    useAegis();
  const [items, setItems] = useState<AssetItem[]>([]);
  const [total, setTotal] = useState(0);
  const [shadowCount, setShadowCount] = useState(0);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [envFilter, setEnvFilter] = useState("All");
  const [shadowOnly, setShadowOnly] = useState(initialShadow);
  const [exposedOnly, setExposedOnly] = useState(initialExposed);
  const [minConf, setMinConf] = useState(0);
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  // Sync URL query params when navigating between /assets and /assets?shadow=true
  useEffect(() => {
    setShadowOnly(searchParams.get("shadow") === "true");
    setExposedOnly(searchParams.get("exposed") === "true");
  }, [searchParams]);

  const hasActiveFilters =
    envFilter !== "All" || shadowOnly || exposedOnly || minConf > 0 || search.trim().length > 0;

  const resetFilters = () => {
    setEnvFilter("All");
    setShadowOnly(false);
    setExposedOnly(false);
    setMinConf(0);
    setSearch("");
  };

  const fetchAssets = useCallback(async () => {
    if (!selectedOrg) {
      setItems([]);
      setTotal(0);
      setShadowCount(0);
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await aegisApi.listAssets({
        org_id: selectedOrg.id,
        environment: envFilter === "All" ? undefined : envFilter,
        is_shadow: shadowOnly ? true : undefined,
        is_exposed_non_prod: exposedOnly ? true : undefined,
        min_confidence: minConf > 0 ? minConf / 100 : undefined,
        search: search.trim() || undefined,
        limit: 200,
      });
      setItems(res.items);
      setTotal(res.total);
      setShadowCount(res.shadow_count);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load assets.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrg, envFilter, shadowOnly, exposedOnly, minConf, search]);

  useEffect(() => {
    void fetchAssets();
  }, [fetchAssets, refreshToken]);

  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  return (
    <div className="bg-white pb-16 pt-8">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        {/* Header */}
        <div className="flex flex-col justify-between gap-3 border-b border-[rgba(10,22,40,0.10)] pb-5 sm:flex-row sm:items-end">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                01 · PASSIVE DISCOVERY &amp; ENVIRONMENT INVENTORY
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px] lg:text-[36px]">
              Assets &amp; Shadow Assets
            </h1>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-[#3B4C66] tabular-nums">
            <span>
              {hasActiveFilters ? "SHOWING:" : "TOTAL:"}{" "}
              <strong className="text-[#0A1628]">{total}</strong>
            </span>
            <span>
              SHADOW: <strong className="text-[#FF4D2E]">{shadowCount}</strong>
            </span>
          </div>
        </div>

        {loadingInit ? (
          <div className="mt-8 space-y-3">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
            ))}
          </div>
        ) : !backendOnline || !selectedOrg ? (
          <div className="mt-8">
            <EmptyStateBanner />
          </div>
        ) : (
          <>
            {/* Filter Ribbon */}
            <div className="mt-6 space-y-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4">
              <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
                <div className="flex flex-nowrap items-center gap-2 overflow-x-auto no-scrollbar -mx-1 px-1 pb-1 sm:flex-wrap sm:overflow-visible sm:pb-0">
                  {ENVIRONMENTS.map((env) => (
                    <button
                      key={env}
                      type="button"
                      aria-pressed={envFilter === env}
                      onClick={() => setEnvFilter(env)}
                      className={`inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full px-3.5 text-xs font-medium transition-all duration-200 ${
                        envFilter === env
                          ? "bg-[#0038A8] text-white"
                          : "border border-[rgba(10,22,40,0.10)] bg-white text-[#3B4C66] hover:border-[#0038A8]/30 hover:text-[#0A1628]"
                      }`}
                    >
                      {env}
                    </button>
                  ))}
                </div>

                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-8 shrink-0 items-center gap-1.5 self-start rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] transition-colors hover:border-[#0038A8] hover:text-[#0038A8] sm:self-auto"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset Filters
                  </button>
                )}
              </div>

              <div className="flex flex-col justify-between gap-3 border-t border-[rgba(10,22,40,0.08)] pt-3 md:flex-row md:items-center">
                <div className="flex w-full flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center md:w-auto">
                  <div className="relative w-full sm:w-56">
                    <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#3B4C66]" />
                    <input
                      type="text"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Search hostname..."
                      aria-label="Search assets by hostname"
                      className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white pl-9 pr-4 text-xs text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9"
                    />
                  </div>

                  <div className="flex flex-wrap items-center gap-4">
                    <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-[#0A1628]">
                      <input
                        type="checkbox"
                        checked={shadowOnly}
                        onChange={(e) => setShadowOnly(e.target.checked)}
                        className="h-4 w-4 accent-[#FF4D2E]"
                      />
                      Shadow Only
                    </label>

                    <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-[#0A1628]">
                      <input
                        type="checkbox"
                        checked={exposedOnly}
                        onChange={(e) => setExposedOnly(e.target.checked)}
                        className="h-4 w-4 accent-[#FF4D2E]"
                      />
                      Exposed Non-Prod
                    </label>
                  </div>
                </div>

                <div className="flex items-center gap-3 font-mono text-xs text-[#3B4C66]">
                  <span className="shrink-0">Min Confidence:</span>
                  <input
                    type="range"
                    min={0}
                    max={95}
                    step={5}
                    value={minConf}
                    onChange={(e) => setMinConf(Number(e.target.value))}
                    aria-label="Minimum attribution confidence percentage"
                    className="flex-1 accent-[#0038A8] sm:w-28 sm:flex-none"
                  />
                  <span className="w-9 text-right font-semibold text-[#0038A8] tabular-nums">{minConf}%</span>
                </div>
              </div>
            </div>

            {errorMsg && (
              <div className="mt-6 flex items-center justify-between gap-3 rounded-2xl border border-[#FF4D2E]/30 bg-[#FFF1EE] px-5 py-3.5 text-sm text-[#0A1628]">
                <span className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-[#FF4D2E]" />
                  {errorMsg}
                </span>
                <button
                  type="button"
                  onClick={() => void fetchAssets()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm hover:bg-[#FF4D2E] hover:text-white"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
              </div>
            )}

            {/* Hairline Expandable Table */}
            {loading ? (
              <div className="mt-8 space-y-3">
                {[1, 2, 3, 4].map((i) => (
                  <div key={i} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
                ))}
              </div>
            ) : items.length === 0 ? (
              <div className="py-14 text-center">
                <p className="font-mono text-xs text-[#3B4C66]">
                  No assets match the current filters.
                </p>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-3 inline-flex h-8 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] px-3.5 text-xs font-medium text-[#0038A8] hover:border-[#0038A8]"
                  >
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              <div className="mt-6 divide-y divide-[rgba(10,22,40,0.10)] border-y border-[rgba(10,22,40,0.10)]">
                {items.map((asset) => {
                  const isOpen = expandedId === asset.id;
                  const daysExpiry = asset.tls_metadata_json?.days_to_expiry;
                  return (
                    <div key={asset.id} className="ui-row-interactive rounded-xl px-1 py-4 sm:-mx-4 sm:px-4 sm:py-3.5">
                      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedId(isOpen ? null : asset.id)}
                          className="flex min-w-0 flex-1 items-start gap-3 text-left md:items-center"
                        >
                          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors duration-200 hover:border-[#0038A8] md:mt-0">
                            {isOpen ? <Minus className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                          </span>

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
                              <span
                                title={asset.hostname}
                                className="break-all font-display text-[15px] font-semibold text-[#0A1628] sm:break-words"
                              >
                                {asset.hostname}
                              </span>
                              <span className="inline-flex h-6 items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] px-2.5 font-mono text-[10px] uppercase text-[#3B4C66]">
                                {asset.asset_type}
                              </span>
                              <span
                                className={`inline-flex h-6 items-center rounded-full px-2.5 font-mono text-[10px] font-semibold uppercase ${
                                  asset.is_exposed_non_prod
                                    ? "bg-[#FFF1EE] text-[#D9381E]"
                                    : asset.environment === "Production"
                                      ? "bg-[#0038A8]/10 text-[#0038A8]"
                                      : "bg-[#F7F9FC] text-[#3B4C66]"
                                }`}
                              >
                                {asset.environment}
                              </span>
                              {asset.is_shadow && (
                                <span className="inline-flex h-6 items-center rounded-full bg-[#FF4D2E] px-2.5 font-mono text-[10px] font-semibold uppercase text-white">
                                  SHADOW ASSET
                                </span>
                              )}
                            </div>
                            <p className="mt-1 break-words font-mono text-xs text-[#3B4C66]">
                              IP: {asset.ip_addresses?.length ? asset.ip_addresses.join(", ") : NOT_AVAILABLE} ·
                              ASN: {formatText(asset.asn)} · WAF/CDN: {formatText(asset.cdn_waf, "None detected")}
                            </p>
                          </div>
                        </button>

                        <div className="flex shrink-0 items-center justify-between gap-3 border-t border-[rgba(10,22,40,0.06)] pt-2.5 md:justify-end md:gap-4 md:border-t-0 md:pt-0">
                          <div className="font-mono text-xs tabular-nums md:text-right">
                            <span className="text-[#3B4C66]">ATTR </span>
                            <strong className="text-[#0038A8]">
                              {formatPercent(asset.attribution_confidence, { isRatio: true, decimals: 0 })}
                            </strong>
                          </div>

                          <button
                            type="button"
                            onClick={() =>
                              openEvidence({
                                title: asset.hostname,
                                subtitle: `${asset.environment} · ${asset.asset_type}`,
                                badge: asset.is_shadow ? "SHADOW ASSET" : "KNOWN CMDB",
                                badgeTone: asset.is_shadow ? "coral" : "cobalt",
                                findingType: "SHADOW_ASSET",
                                findingId: asset.id,
                                summary: formatText(asset.evidence_json?.summary, ""),
                                severity: asset.is_exposed_non_prod
                                  ? "High (Exposed Non-Prod)"
                                  : asset.is_shadow
                                    ? "Medium (Shadow Asset)"
                                    : "Info (Known Inventory)",
                                priority: `${asset.environment} · ${asset.asset_type.toUpperCase()}`,
                                confidence: asset.attribution_confidence,
                                evidenceSource:
                                  "Passive CT Logs, Passive DNS, HTTP/TLS Metadata & 5-Signal Attribution",
                                provenanceKind: asset.is_shadow
                                  ? "deterministic_rule"
                                  : "manual_supplied",
                                provenanceNote: asset.is_shadow
                                  ? "Attributed via deterministic multi-signal correlation; absent from operator-supplied CMDB inventory."
                                  : "Directly matched against operator-supplied known CMDB inventory and corroborated by passive telemetry.",
                                observations: (asset.attribution_signals_json?.signals || [])
                                  .filter((s) => s.matched)
                                  .map((s) => ({
                                    label: s.signal.replace(/_/g, " ").toUpperCase(),
                                    detail: s.detail,
                                    source: s.source,
                                  })),
                                classificationExplanation:
                                  asset.env_evidence_json.length > 0
                                    ? `${asset.environment} (${formatPercent(asset.env_confidence, { isRatio: true, decimals: 0 })}): ${asset.env_evidence_json
                                        .map((e) => e.detail)
                                        .join(" ")}`
                                    : `Classified as ${asset.environment} (${formatPercent(asset.env_confidence, { isRatio: true, decimals: 0 })}).`,
                                scoreBreakdownItems: (
                                  asset.attribution_signals_json?.signals || []
                                ).map((sig) => ({
                                  label: sig.signal,
                                  value: formatPercent(sig.weight, {
                                    isRatio: true,
                                    decimals: 0,
                                    signed: true,
                                  }),
                                  detail: sig.detail,
                                  tone: sig.matched ? "cobalt" : "neutral",
                                })),
                                remediation: asset.is_exposed_non_prod
                                  ? `Restrict public internet access to non-production ${asset.environment} host ${asset.hostname} behind VPN/allowlist and confirm WAF coverage.`
                                  : asset.is_shadow
                                    ? `Verify ownership of uninventoried host ${asset.hostname}, register it in the CMDB, or decommission if obsolete.`
                                    : undefined,
                                lastUpdated: asset.last_seen,
                                humanReviewStatus: asset.is_shadow
                                  ? "Pending CMDB owner verification"
                                  : "Matched against supplied CMDB inventory",
                                json: {
                                  evidence: asset.evidence_json,
                                  tls_metadata: asset.tls_metadata_json,
                                  env_evidence: asset.env_evidence_json,
                                },
                              })
                            }
                            className="inline-flex min-h-[40px] items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-4 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] md:h-9 md:min-h-0 md:px-3.5"
                          >
                            Evidence
                          </button>
                        </div>
                      </div>

                      {isOpen && (
                        <div className="mt-4 grid grid-cols-1 gap-4 pl-0 md:pl-11 lg:grid-cols-3">
                          <div className="space-y-2 rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4 font-mono text-xs">
                            <p className="text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              Infrastructure &amp; TLS Metadata
                            </p>
                            <p>Cloud: <span className="text-[#0A1628]">{formatText(asset.cloud_provider)}</span></p>
                            <p>CDN / WAF: <span className="text-[#0A1628]">{formatText(asset.cdn_waf, "None (Direct Exposure)")}</span></p>
                            <p>Favicon mmh3: <span className="text-[#0A1628]">{formatText(asset.favicon_hash)}</span></p>
                            <p>
                              TLS Org:{" "}
                              <span className="text-[#0A1628]">
                                {formatText(asset.tls_metadata_json?.subject_org, "DV / Not present")}
                              </span>
                            </p>
                            <p>
                              TLS Expiry:{" "}
                              <span
                                className={
                                  isValidNumber(daysExpiry) && daysExpiry <= 30
                                    ? "font-semibold text-[#FF4D2E]"
                                    : "text-[#0A1628]"
                                }
                              >
                                {isValidNumber(daysExpiry) ? `${Math.round(daysExpiry)} days` : NOT_AVAILABLE}
                              </span>
                            </p>
                          </div>

                          <div className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              5-Signal Attribution Breakdown
                            </p>
                            <ul className="mt-2.5 space-y-2">
                              {(asset.attribution_signals_json?.signals || []).map((sig) => (
                                <li key={sig.signal} className="flex items-start justify-between gap-2 text-xs">
                                  <span className="flex items-center gap-1.5 text-[#0A1628]">
                                    {sig.matched ? (
                                      <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#0038A8]" />
                                    ) : (
                                      <span className="h-3.5 w-3.5 shrink-0 rounded-full border border-[rgba(10,22,40,0.2)]" />
                                    )}
                                    <span className="font-mono text-[11px]">{sig.signal}</span>
                                  </span>
                                  <span className="font-mono text-[11px] text-[#3B4C66] tabular-nums">
                                    {formatPercent(sig.weight, { isRatio: true, decimals: 0, signed: true })}
                                  </span>
                                </li>
                              ))}
                            </ul>
                          </div>

                          <div className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              Environment Classification ({formatPercent(asset.env_confidence, { isRatio: true, decimals: 0 })})
                            </p>
                            <ul className="mt-2.5 space-y-2">
                              {asset.env_evidence_json.slice(0, 4).map((ev, idx) => (
                                <li key={idx} className="flex items-start gap-2 text-xs text-[#0A1628]">
                                  {ev.feature === "exposed_non_prod_alert" ? (
                                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#FF4D2E]" />
                                  ) : (
                                    <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#0038A8]" />
                                  )}
                                  <span>{ev.detail}</span>
                                </li>
                              ))}
                            </ul>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}

export default function AssetsPage() {
  return (
    <Suspense
      fallback={
        <div className="mx-auto max-w-[1360px] px-4 py-12 sm:px-6 lg:px-8">
          <div className="h-64 animate-pulse rounded-2xl bg-[#F7F9FC]" />
        </div>
      }
    >
      <AssetsWorkspaceInner />
    </Suspense>
  );
}
