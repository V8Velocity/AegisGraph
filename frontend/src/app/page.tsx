"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  AlertTriangle,
  ArrowRight,
  Clock,
  Flame,
  GitBranch,
  Globe,
  Info,
  Minus,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import {
  calculateTriageCompletionPercent,
  classifyDataSource,
  formatDateTime,
  formatFixed,
  formatPercent,
  formatReductionPercent,
  formatShortDateTime,
  groupApiEndpoints,
  groupThirdPartyVendors,
  isValidNumber,
  NOT_AVAILABLE,
} from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { RiskDistributionDonut } from "@/components/RiskDistributionDonut";
import { HistoricalChangesChart } from "@/components/HistoricalChangesChart";
import { BriscBreakdownBar } from "@/components/BriscBreakdownBar";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type {
  APIListResponse,
  AssetListResponse,
  DriftTimelineResponse,
  EnvironmentSummaryResponse,
  PrioritizedRiskListResponse,
  ThirdPartyListResponse,
  TriageFunnelResponse,
  VulnerabilityListResponse,
} from "@/types/aegis";

interface OverviewData {
  assets: AssetListResponse;
  envSummary: EnvironmentSummaryResponse;
  apis: APIListResponse;
  vulns: VulnerabilityListResponse;
  supplyChain: ThirdPartyListResponse;
  risks: PrioritizedRiskListResponse;
  drift: DriftTimelineResponse;
  funnel: TriageFunnelResponse | null;
}

export default function ExecutiveOverviewPage() {
  const {
    loadingInit,
    backendOnline,
    organizations,
    selectedOrg,
    selectOrgId,
    scans,
    latestScan,
    scanMode,
    isScanning,
    refreshToken,
    triggerScan,
    loadAuBankDemo,
    scanCustomDomain,
    openEvidence,
  } = useAegis();

  const [data, setData] = useState<OverviewData | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [expandedRiskId, setExpandedRiskId] = useState<string | null>(null);
  const [customDomain, setCustomDomain] = useState("example.com");

  const loadDashboard = useCallback(async () => {
    if (!selectedOrg) {
      setData(null);
      setErrorMessage(null);
      return;
    }
    setLoading(true);
    setErrorMessage(null);
    try {
      const [assets, envSummary, apis, vulns, supplyChain, risks, drift, funnel] =
        await Promise.all([
          aegisApi.listAssets({ org_id: selectedOrg.id, limit: 200 }),
          aegisApi.getEnvironmentsSummary(selectedOrg.id),
          aegisApi.listApis({ org_id: selectedOrg.id, limit: 200 }),
          aegisApi.listVulnerabilities({ org_id: selectedOrg.id, limit: 200 }),
          aegisApi.listSupplyChain(selectedOrg.id),
          aegisApi.getPrioritizedRisks({ org_id: selectedOrg.id, limit: 5 }),
          aegisApi.getDriftTimeline(selectedOrg.id, { limit: 25 }),
          latestScan
            ? aegisApi.getTriageFunnel(latestScan.id).catch(() => null)
            : Promise.resolve(null),
        ]);
      setData({ assets, envSummary, apis, vulns, supplyChain, risks, drift, funnel });
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Failed to load dashboard telemetry from backend."
      );
    } finally {
      setLoading(false);
    }
  }, [selectedOrg, latestScan]);

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard, refreshToken]);

  const topFiveRisks = useMemo(() => data?.risks.items.slice(0, 5) || [], [data]);
  const driftEvents = useMemo(() => {
    const sevRank: Record<string, number> = {
      CRITICAL: 1,
      HIGH: 2,
      MEDIUM: 3,
      LOW: 4,
      INFO: 5,
    };
    return [...(data?.drift.items || [])]
      .sort((a, b) => {
        const ra = sevRank[a.severity.toUpperCase()] ?? 6;
        const rb = sevRank[b.severity.toUpperCase()] ?? 6;
        if (ra !== rb) return ra - rb;
        return new Date(b.detected_at).getTime() - new Date(a.detected_at).getTime();
      })
      .slice(0, 6);
  }, [data]);

  // Shared vendor deduplication ensures identical vendor counts between / and /supply-chain
  const vendorSummary = useMemo(() => {
    const rawItems = data?.supplyChain.items || [];
    const grouped = groupThirdPartyVendors(rawItems);
    return {
      uniqueCount: grouped.length,
      thirdPartyCount: grouped.filter((r) => r.tier === "3rd-Party").length,
      fourthPartyCount: grouped.filter((r) => r.tier === "4th-Party").length,
      missingSriCount: grouped.filter((r) => r.missingSri).length,
      totalEndpoints: rawItems.length,
      topVendors: grouped.slice(0, 5),
    };
  }, [data]);

  // Shared non-destructive API grouping keeps dashboard counts 100% consistent with /apis
  const apiSummary = useMemo(() => {
    const rawApis = data?.apis.items || [];
    const grouped = groupApiEndpoints(rawApis);
    return {
      uniqueCount: grouped.length,
      rawCount: rawApis.length,
      shadowCount: grouped.filter((g) => g.primary.is_shadow_api).length,
      leakedCount: grouped.filter((g) => g.primary.exposure_level === "Internal-Leaked").length,
    };
  }, [data]);

  const vulnCounts = useMemo(() => {
    if (!data) return null;
    const manualReview =
      typeof data.vulns.needs_manual_review_count === "number"
        ? data.vulns.needs_manual_review_count
        : data.vulns.items.filter((v) => v.ai_verdict === "Needs Manual Review").length;
    return {
      total: data.vulns.total,
      exploitable: data.vulns.likely_exploitable_count,
      manualReview,
      wafMitigated: data.vulns.mitigated_by_waf_count,
      falsePositive: data.vulns.false_positive_count,
    };
  }, [data]);

  // Triage completion: ((Total Findings - Manual Review) / Total Findings) * 100
  // Strictly separate from raw-banner false-positive reduction.
  const triageCompletion = useMemo(() => {
    if (!vulnCounts) return null;
    return calculateTriageCompletionPercent(vulnCounts.total, vulnCounts.manualReview, 1);
  }, [vulnCounts]);

  const falsePositiveReductionPct = useMemo(() => {
    if (!data?.funnel) return null;
    const eliminated = Math.max(
      0,
      data.funnel.raw_cves_matched - data.funnel.verified_actionable
    );
    return formatReductionPercent(data.funnel.raw_cves_matched, eliminated, 1);
  }, [data]);

  const handleRerunDrift = () => {
    if (selectedOrg?.primary_domains.includes("demo-bank.sandbox.local")) {
      void loadAuBankDemo();
    } else {
      void triggerScan({ mode: "snapshot_replay", snapshotVariant: "day2_drift" });
    }
  };

  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  const lastUpdatedLabel = latestScan
    ? formatDateTime(latestScan.completed_at || latestScan.started_at)
    : NOT_AVAILABLE;

  return (
    <div className="min-h-[calc(100vh-3.5rem)] bg-[#F7F9FC] pb-12 text-[#0A1628]">
      {/* =================================================================== */}
      {/* 2. COMPACT EXECUTIVE WORKSPACE HEADER                               */}
      {/* =================================================================== */}
      <div className="border-b border-[rgba(10,22,40,0.08)] bg-white">
        <div className="mx-auto max-w-[1360px] px-4 py-4 sm:px-6 lg:px-8">
          <div className="flex flex-col justify-between gap-3 lg:flex-row lg:items-center">
            {/* Left: Compact Heading + Org / Data Source / Timestamp */}
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="font-display text-xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-2xl">
                  Security Overview
                </h1>
                <DataSourceBadge source={dataSource} />
                <span
                  className={`inline-flex h-6 items-center gap-1.5 rounded-full px-2.5 font-mono text-[10px] font-semibold uppercase ${
                    backendOnline
                      ? "bg-[#0038A8]/10 text-[#0038A8]"
                      : "bg-[#FFF1EE] text-[#D9381E]"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      backendOnline ? "bg-[#0038A8]" : "bg-[#FF4D2E]"
                    }`}
                  />
                  {backendOnline ? "Engine Online" : "Offline"}
                </span>
              </div>

              <div className="mt-1.5 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#3B4C66]">
                <span className="inline-flex min-w-0 flex-wrap items-center gap-1.5 font-medium text-[#0A1628]">
                  <Globe className="h-3.5 w-3.5 shrink-0 text-[#0038A8]" />
                  <span className="break-words">
                    {selectedOrg ? selectedOrg.name : "No organization selected"}
                  </span>
                  {selectedOrg?.primary_domains?.[0] && (
                    <span className="break-all font-mono text-[11px] font-normal text-[#3B4C66]">
                      ({selectedOrg.primary_domains[0]})
                    </span>
                  )}
                </span>
                <span className="inline-flex items-center gap-1.5 font-mono text-[11px]">
                  <Clock className="h-3.5 w-3.5 shrink-0 text-[#3B4C66]" />
                  Last Updated: {lastUpdatedLabel}
                </span>
              </div>
            </div>

            {/* Right: Responsive Workspace Action Controls (full-width on mobile, inline on sm+) */}
            <div className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row sm:flex-wrap sm:items-center">
              <select
                id="org-select"
                aria-label="Select authorized organization"
                value={selectedOrg?.id || ""}
                onChange={(e) => selectOrgId(e.target.value)}
                disabled={organizations.length === 0}
                className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-[#F7F9FC] px-3.5 text-xs font-medium text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9 sm:w-auto sm:max-w-[240px]"
              >
                {organizations.length === 0 ? (
                  <option value="">No organizations</option>
                ) : (
                  organizations.map((org) => (
                    <option key={org.id} value={org.id}>
                      {org.name}
                    </option>
                  ))
                )}
              </select>

              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void scanCustomDomain(customDomain, "live_passive");
                }}
                className="flex h-10 w-full items-center gap-1 rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] p-0.5 pl-3.5 transition-colors duration-200 focus-within:border-[#0038A8] focus-within:bg-white sm:h-9 sm:w-auto sm:pl-3"
              >
                <input
                  type="text"
                  value={customDomain}
                  onChange={(e) => setCustomDomain(e.target.value)}
                  placeholder="example.com"
                  aria-label="Allowlisted live passive domain"
                  className="min-w-0 flex-1 bg-transparent font-mono text-xs text-[#0A1628] focus:outline-none sm:w-28 sm:flex-none"
                />
                <button
                  type="submit"
                  disabled={isScanning || !backendOnline}
                  className="inline-flex h-9 shrink-0 items-center whitespace-nowrap rounded-full bg-white px-3 text-[11px] font-semibold text-[#0038A8] shadow-sm transition-all duration-200 hover:bg-[#0038A8] hover:text-white disabled:opacity-40 sm:h-8 sm:px-2.5"
                >
                  Live Scan
                </button>
              </form>

              <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:items-center">
                <button
                  type="button"
                  disabled={isScanning || !backendOnline}
                  onClick={() => void loadAuBankDemo()}
                  className="inline-flex h-10 w-full items-center justify-center gap-1.5 whitespace-nowrap rounded-full bg-[#0038A8] px-3.5 text-xs font-semibold text-white transition-all duration-200 hover:bg-[#002884] hover:shadow-sm active:scale-[0.98] disabled:opacity-50 sm:h-9 sm:w-auto"
                >
                  <Sparkles className="h-3.5 w-3.5 shrink-0" />
                  Load Demo
                </button>

                <button
                  type="button"
                  disabled={isScanning || !backendOnline || !selectedOrg}
                  onClick={handleRerunDrift}
                  className="inline-flex h-10 w-full items-center justify-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#FF4D2E] hover:text-[#FF4D2E] active:scale-[0.98] disabled:opacity-40 sm:h-9 sm:w-auto"
                >
                  <GitBranch className="h-3.5 w-3.5 shrink-0" />
                  Day-2 Drift
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Main Executive Dashboard Workspace */}
      <div className="mx-auto max-w-[1360px] space-y-6 px-4 pt-6 sm:px-6 lg:px-8">
        {/* Error State Banner */}
        {errorMessage && (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#FF4D2E]/30 bg-[#FFF1EE] px-5 py-3.5 text-sm text-[#0A1628]">
            <div className="flex items-center gap-2.5">
              <AlertTriangle className="h-4 w-4 shrink-0 text-[#FF4D2E]" />
              <span>{errorMessage}</span>
            </div>
            <button
              type="button"
              onClick={() => void loadDashboard()}
              className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm transition-colors hover:bg-[#FF4D2E] hover:text-white"
            >
              <RefreshCw className="h-3 w-3" />
              Retry
            </button>
          </div>
        )}

        {/* Empty / Offline Gate */}
        {!loadingInit && (!backendOnline || !selectedOrg) ? (
          <EmptyStateBanner />
        ) : (
          <div className="space-y-6">
            {/* =============================================================== */}
            {/* 3. FIVE INTERACTIVE KPI CARDS                                   */}
            {/* =============================================================== */}
            <section aria-label="Executive KPI summary">
              {loading && !data ? (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 md:gap-4 lg:grid-cols-5">
                  {[1, 2, 3, 4, 5].map((k) => (
                    <div
                      key={k}
                      className="h-[118px] animate-pulse rounded-2xl border border-[rgba(10,22,40,0.08)] bg-white p-4"
                    />
                  ))}
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 md:gap-4 lg:grid-cols-5">
                  {[
                    {
                      label: "External Assets",
                      value: data ? String(data.assets.total) : NOT_AVAILABLE,
                      meta: data
                        ? `${data.envSummary.exposed_non_prod_count} exposed non-prod`
                        : "Discovered attack surface",
                      subMeta: data
                        ? `${apiSummary.uniqueCount} unique APIs (${apiSummary.rawCount} obs)`
                        : null,
                      tooltip: data
                        ? `${data.assets.total} discovered external assets, ${data.envSummary.exposed_non_prod_count} exposed non-prod hosts, and ${apiSummary.uniqueCount} unique APIs (${apiSummary.rawCount} raw observations).`
                        : undefined,
                      href: "/assets",
                      accent:
                        (data?.envSummary.exposed_non_prod_count ?? 0) > 0 ? "coral" : "cobalt",
                    },
                    {
                      label: "Shadow Assets",
                      value: data ? String(data.assets.shadow_count) : NOT_AVAILABLE,
                      meta: data
                        ? `${apiSummary.shadowCount} shadow APIs · ${apiSummary.leakedCount} leaked`
                        : "Uninventoried outside CMDB",
                      subMeta: data ? "Uninventoried outside CMDB" : null,
                      tooltip: data
                        ? `${data.assets.shadow_count} assets absent from known CMDB inventory; ${apiSummary.shadowCount} undocumented shadow APIs (${apiSummary.leakedCount} internal-leaked).`
                        : undefined,
                      href: "/assets?shadow=true",
                      accent: (data?.assets.shadow_count ?? 0) > 0 ? "coral" : "cobalt",
                    },
                    {
                      label: "Actionable CVEs",
                      value: data ? String(data.vulns.likely_exploitable_count) : NOT_AVAILABLE,
                      meta: data
                        ? `${data.vulns.cisa_kev_count} CISA KEV${
                            triageCompletion ? ` · ${triageCompletion.formatted} triaged` : ""
                          }`
                        : "Prioritized CVE findings",
                      subMeta: data
                        ? `${vulnCounts?.manualReview ?? 0} manual review of ${vulnCounts?.total ?? 0}${
                            falsePositiveReductionPct ? ` · ${falsePositiveReductionPct} funnel` : ""
                          }`
                        : null,
                      tooltip:
                        data && triageCompletion && vulnCounts
                          ? `Triage Completion = ((${vulnCounts.total} total findings − ${vulnCounts.manualReview} manual review) / ${vulnCounts.total}) × 100 = ${triageCompletion.formatted}. Separate from raw-banner noise reduction${
                              falsePositiveReductionPct && data.funnel
                                ? ` (${falsePositiveReductionPct}: ${data.funnel.raw_cves_matched} raw matches -> ${data.funnel.verified_actionable} post-triage)`
                                : ""
                            }.`
                          : undefined,
                      href: "/vulnerabilities",
                      accent: (data?.vulns.likely_exploitable_count ?? 0) > 0 ? "coral" : "cobalt",
                    },
                    {
                      label: "Total Vendors",
                      value: data ? String(vendorSummary.uniqueCount) : NOT_AVAILABLE,
                      meta: data
                        ? `${vendorSummary.thirdPartyCount} 3rd-party · ${vendorSummary.fourthPartyCount} 4th-party`
                        : "External SDKs & CDNs",
                      subMeta: data ? `${vendorSummary.totalEndpoints} observed endpoints` : null,
                      tooltip: data
                        ? `${vendorSummary.uniqueCount} unique external vendors (${vendorSummary.thirdPartyCount} third-party + ${vendorSummary.fourthPartyCount} fourth-party) observed across ${vendorSummary.totalEndpoints} distinct endpoints/CNAMEs.`
                        : undefined,
                      href: "/supply-chain",
                      accent: "cobalt",
                    },
                    {
                      label: "Recent Drift Alerts",
                      value: data ? String(data.drift.total) : NOT_AVAILABLE,
                      meta: data
                        ? `${data.drift.counts_by_severity?.Critical ?? 0} critical · ${
                            data.drift.counts_by_severity?.High ?? 0
                          } high`
                        : "Scan-over-scan changes",
                      subMeta:
                        dataSource.kind === "synthetic_demo"
                          ? "Day-1 vs Day-2 demo diff"
                          : "Latest scan-over-scan diff",
                      tooltip: data
                        ? `${data.drift.total} changes detected between consecutive snapshots (${data.drift.counts_by_severity?.Critical ?? 0} Critical, ${data.drift.counts_by_severity?.High ?? 0} High).`
                        : undefined,
                      href: "/drift",
                      accent:
                        (data?.drift.counts_by_severity?.Critical ?? 0) > 0 ? "coral" : "cobalt",
                    },
                  ].map((kpi) => {
                    const isCoral = kpi.accent === "coral";
                    const isUnavailable = kpi.value === NOT_AVAILABLE;
                    return (
                      <Link
                        key={kpi.label}
                        href={kpi.href}
                        title={kpi.tooltip || kpi.meta}
                        className="group relative flex flex-col justify-between overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.09)] bg-white p-4 shadow-[0_1px_2px_rgba(10,22,40,0.04)] transition-all duration-200 hover:-translate-y-0.5 hover:border-[#0038A8]/35 hover:shadow-md"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1 font-mono text-[10px] font-semibold uppercase tracking-[0.11em] text-[#3B4C66]">
                            {kpi.label}
                            {kpi.label === "Actionable CVEs" && kpi.tooltip && (
                              <Info
                                className="h-3 w-3 shrink-0 text-[#0038A8]/70"
                                aria-hidden="true"
                              />
                            )}
                          </span>
                          <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#3B4C66] opacity-60 transition-all duration-200 group-hover:translate-x-0.5 group-hover:text-[#0038A8] group-hover:opacity-100" />
                        </div>

                        <div className="mt-2.5 flex items-baseline gap-2">
                          <span
                            className={`font-display font-bold tracking-[-0.03em] tabular-nums ${
                              isUnavailable
                                ? "text-base font-medium text-[#3B4C66]"
                                : isCoral
                                  ? "text-3xl text-[#FF4D2E]"
                                  : "text-3xl text-[#0A1628]"
                            }`}
                          >
                            {kpi.value}
                          </span>
                        </div>

                        <div className="mt-1.5 space-y-0.5">
                          <p
                            title={kpi.tooltip || kpi.meta}
                            className="truncate font-mono text-[11px] font-medium text-[#0A1628]"
                          >
                            {kpi.meta}
                          </p>
                          {kpi.subMeta && (
                            <p
                              title={kpi.tooltip || kpi.subMeta}
                              className="truncate font-mono text-[10px] text-[#3B4C66]"
                            >
                              {kpi.subMeta}
                            </p>
                          )}
                        </div>

                        <span
                          className={`absolute inset-x-0 bottom-0 h-[2.5px] opacity-80 transition-opacity duration-200 group-hover:opacity-100 ${
                            isCoral ? "bg-[#FF4D2E]" : "bg-[#0038A8]"
                          }`}
                        />
                      </Link>
                    );
                  })}
                </div>
              )}
            </section>

            {/* =============================================================== */}
            {/* 4 & 5. RISK DISTRIBUTION DONUT + HISTORICAL CHANGES CHART       */}
            {/* =============================================================== */}
            <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              <div className="min-w-0 lg:col-span-5">
                <RiskDistributionDonut
                  tierCounts={data?.risks.tier_counts || null}
                  vulnCounts={vulnCounts}
                  loading={loading && !data}
                />
              </div>
              <div className="min-w-0 lg:col-span-7">
                <HistoricalChangesChart
                  scans={scans}
                  dataSource={dataSource}
                  loading={loading && !data}
                  isScanning={isScanning}
                  onRunNextScan={handleRerunDrift}
                />
              </div>
            </section>

            {/* =============================================================== */}
            {/* 6. TOP FIVE PRIORITY FINDINGS (SEVERITY, CONFIDENCE, EVIDENCE)  */}
            {/* =============================================================== */}
            <section className="overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.09)] bg-white shadow-[0_1px_2px_rgba(10,22,40,0.04)]">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[rgba(10,22,40,0.08)] px-5 py-4">
                <div>
                  <p className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-[#3B4C66]">
                    B-RISC PRIORITIZATION ENGINE
                  </p>
                  <h2 className="mt-0.5 font-display text-base font-semibold text-[#0A1628]">
                    Top 5 Priority Findings
                  </h2>
                </div>
                <Link
                  href="/vulnerabilities"
                  className="inline-flex h-8 items-center gap-1 rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] px-3 text-xs font-medium text-[#0038A8] transition-colors duration-200 hover:border-[#0038A8] hover:bg-white"
                >
                  All Findings <ArrowRight className="h-3.5 w-3.5" />
                </Link>
              </div>

              {loading && !data ? (
                <div className="space-y-3 p-5">
                  {[1, 2, 3, 4, 5].map((k) => (
                    <div key={k} className="h-12 animate-pulse rounded-xl bg-[#F7F9FC]" />
                  ))}
                </div>
              ) : topFiveRisks.length === 0 ? (
                <div className="px-5 py-10 text-center">
                  <p className="text-sm font-medium text-[#0A1628]">No prioritized findings yet</p>
                  <p className="mt-1 text-xs text-[#3B4C66]">
                    Run a passive scan to compute B-RISC scores across assets, APIs, CVEs, and vendors.
                  </p>
                </div>
              ) : (
                <div className="divide-y divide-[rgba(10,22,40,0.08)]">
                  {topFiveRisks.map((risk) => {
                    const isOpen = expandedRiskId === risk.risk_id;
                    const isCritical = risk.severity_tier === "Critical";
                    const rawConf = risk.score_breakdown?.factors?.confidence?.score;
                    const confidenceLabel = formatPercent(rawConf, { decimals: 0 });
                    const confidenceRatio = isValidNumber(rawConf) ? rawConf / 100 : undefined;

                    return (
                      <div key={risk.risk_id} className="px-4 py-4 transition-colors duration-200 hover:bg-[#F7F9FC]/70 sm:px-5 sm:py-3.5">
                        <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                          <button
                            type="button"
                            aria-expanded={isOpen}
                            onClick={() => setExpandedRiskId(isOpen ? null : risk.risk_id)}
                            className="flex min-w-0 flex-1 items-start gap-3 text-left"
                          >
                            <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors duration-200 hover:border-[#0038A8] md:h-7 md:w-7">
                              {isOpen ? <Minus className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                            </span>
                            <div className="min-w-0 flex-1">
                              {/* Top Line: Rank · Severity · Type · Mobile B-RISC Pill */}
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
                                  <span className="font-mono text-xs font-semibold text-[#0038A8] tabular-nums">
                                    #{String(risk.rank).padStart(2, "0")}
                                  </span>
                                  <span
                                    className={`inline-flex h-5 items-center rounded-full px-2 font-mono text-[10px] font-semibold uppercase ${
                                      isCritical
                                        ? "bg-[#FFF1EE] text-[#D9381E]"
                                        : "bg-[#0038A8]/10 text-[#0038A8]"
                                    }`}
                                  >
                                    {risk.severity_tier}
                                  </span>
                                  <span className="inline-flex h-5 items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-white px-2 font-mono text-[10px] uppercase text-[#3B4C66]">
                                    {risk.risk_type.replace("_", " ")}
                                  </span>
                                </div>

                                <span
                                  className={`font-mono text-xs font-bold tabular-nums md:hidden ${
                                    isCritical ? "text-[#FF4D2E]" : "text-[#0038A8]"
                                  }`}
                                >
                                  B-RISC {formatFixed(risk.brisc_score, 1)}
                                </span>
                              </div>

                              {/* Middle: Full Title & Hostname with safe wrapping */}
                              <p
                                title={risk.title}
                                className="mt-1.5 break-words text-sm font-semibold leading-snug text-[#0A1628] md:mt-1 md:truncate"
                              >
                                {risk.title}
                              </p>
                              <p className="mt-0.5 break-all font-mono text-[11px] text-[#3B4C66] sm:break-words">
                                {risk.asset_hostname} · {risk.environment}
                              </p>
                            </div>
                          </button>

                          {/* Mobile Bottom Bar / Desktop Right Metrics & Evidence CTA */}
                          <div className="flex shrink-0 items-center justify-between gap-3 border-t border-[rgba(10,22,40,0.06)] pt-2.5 md:justify-end md:gap-4 md:border-t-0 md:pt-0">
                            <div className="flex items-center gap-4">
                              <div className="text-left font-mono tabular-nums md:text-right">
                                <p className="text-[9px] uppercase text-[#3B4C66]">CONFIDENCE</p>
                                <p className="text-xs font-semibold text-[#0A1628]">{confidenceLabel}</p>
                              </div>

                              <div className="hidden text-right font-mono tabular-nums md:block">
                                <p className="text-[9px] uppercase text-[#3B4C66]">B-RISC</p>
                                <p
                                  className={`font-display text-lg font-bold leading-none ${
                                    isCritical ? "text-[#FF4D2E]" : "text-[#0038A8]"
                                  }`}
                                >
                                  {formatFixed(risk.brisc_score, 1)}
                                </p>
                              </div>
                            </div>

                            <button
                              type="button"
                              onClick={() =>
                                openEvidence({
                                  title: risk.title,
                                  subtitle: `${risk.asset_hostname} · ${risk.environment}`,
                                  badge: risk.severity_tier,
                                  badgeTone: isCritical ? "coral" : "cobalt",
                                  findingType:
                                    risk.risk_type === "vulnerability"
                                      ? "CVE"
                                      : risk.risk_type === "supply_chain"
                                        ? "SUPPLY_CHAIN"
                                        : risk.risk_type === "threat_intel"
                                          ? "THREAT_LEAD"
                                          : "SHADOW_ASSET",
                                  findingId: risk.risk_id,
                                  summary: risk.summary,
                                  severity: risk.severity_tier,
                                  priority: `Rank #${risk.rank} · B-RISC ${formatFixed(risk.brisc_score, 1)} / 100`,
                                  confidence: confidenceRatio,
                                  evidenceSource: `B-RISC Prioritization Engine (${risk.risk_type.replace("_", " ")})`,
                                  provenanceKind: "deterministic_rule",
                                  provenanceNote:
                                    "Weighted deterministic composite score computed from exploitability, criticality, exposure, WAF gap, and signal confidence.",
                                  observations: Object.entries(
                                    risk.score_breakdown?.factors || {}
                                  ).map(([k, factor]) => ({
                                    label: k.replace(/_/g, " ").toUpperCase(),
                                    detail: factor.reason,
                                    source: `+${formatFixed(factor.weighted_points, 1)} pts`,
                                  })),
                                  classificationExplanation: risk.summary,
                                  briscBreakdown: risk.score_breakdown,
                                  remediation: risk.recommended_action,
                                  lastUpdated:
                                    latestScan?.completed_at || latestScan?.started_at || null,
                                  humanReviewStatus: "Not yet reviewed (automated B-RISC ranking)",
                                  json: {
                                    score_breakdown: risk.score_breakdown,
                                    evidence: risk.evidence_json,
                                  },
                                })
                              }
                              className="inline-flex min-h-[36px] items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-4 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] md:h-8 md:px-3"
                            >
                              Evidence
                            </button>
                          </div>
                        </div>

                        {isOpen && (
                          <div className="mt-3.5 space-y-3 pl-0 md:pl-10">
                            <BriscBreakdownBar breakdown={risk.score_breakdown} />
                            <div className="grid grid-cols-1 gap-3 rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-3.5 lg:grid-cols-2">
                              <div>
                                <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#3B4C66]">
                                  Why It Ranked #{risk.rank}
                                </p>
                                <p className="mt-1 text-xs leading-relaxed text-[#0A1628]">
                                  {risk.summary}
                                </p>
                              </div>
                              <div>
                                <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                                  Recommended Action
                                </p>
                                <p className="mt-1 text-xs leading-relaxed text-[#0A1628]">
                                  {risk.recommended_action}
                                </p>
                              </div>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* =============================================================== */}
            {/* 7 & 8. RECENT CHANGES TIMELINE + THIRD-PARTY DEPENDENCY SUMMARY */}
            {/* =============================================================== */}
            <section className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              {/* 7. Recent Changes Timeline */}
              <div className="flex min-w-0 flex-col overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.09)] bg-white shadow-[0_1px_2px_rgba(10,22,40,0.04)] lg:col-span-7">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[rgba(10,22,40,0.08)] px-5 py-4">
                  <div>
                    <p className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-[#3B4C66]">
                      CONTINUOUS MONITORING · SCAN DIFF
                    </p>
                    <h2 className="mt-0.5 font-display text-base font-semibold text-[#0A1628]">
                      Recent Changes Timeline
                    </h2>
                  </div>
                  <Link
                    href="/drift"
                    className="inline-flex h-8 items-center gap-1 rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] px-3 text-xs font-medium text-[#0038A8] transition-colors duration-200 hover:border-[#0038A8] hover:bg-white"
                  >
                    Full Timeline <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </div>

                {loading && !data ? (
                  <div className="space-y-3 p-5">
                    {[1, 2, 3, 4].map((k) => (
                      <div key={k} className="h-12 animate-pulse rounded-xl bg-[#F7F9FC]" />
                    ))}
                  </div>
                ) : driftEvents.length === 0 ? (
                  <div className="flex flex-1 flex-col items-center justify-center px-5 py-10 text-center">
                    <p className="text-sm font-medium text-[#0A1628]">No scan-over-scan drift recorded</p>
                    <p className="mt-1 max-w-sm text-xs text-[#3B4C66]">
                      Run a second passive scan or Day-2 Drift check to surface newly exposed portals,
                      expiring certificates, and script changes.
                    </p>
                  </div>
                ) : (
                  <div className="divide-y divide-[rgba(10,22,40,0.08)]">
                    {driftEvents.map((ev) => {
                      const isCritical = ev.severity === "Critical";
                      const isHigh = isCritical || ev.severity === "High";
                      return (
                        <div
                          key={ev.id}
                          className="flex items-start justify-between gap-3 px-5 py-3 transition-colors duration-200 hover:bg-[#F7F9FC]/70"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`inline-flex h-5 items-center rounded-full px-2 font-mono text-[10px] font-semibold uppercase ${
                                  isCritical
                                    ? "bg-[#FF4D2E] text-white"
                                    : isHigh
                                      ? "bg-[#FFF1EE] text-[#D9381E]"
                                      : "bg-[#0038A8]/10 text-[#0038A8]"
                                }`}
                              >
                                {ev.severity}
                              </span>
                              <span className="font-mono text-[11px] font-semibold text-[#0038A8]">
                                {ev.event_type}
                              </span>
                              <span className="font-mono text-[10px] text-[#3B4C66]">
                                {formatShortDateTime(ev.detected_at)}
                              </span>
                            </div>
                            <p title={ev.title} className="mt-1 break-words text-xs font-medium text-[#0A1628] sm:line-clamp-1">
                              {ev.title}
                            </p>
                          </div>

                          <button
                            type="button"
                            onClick={() =>
                              openEvidence({
                                title: ev.title,
                                subtitle: `Drift Event · ${ev.event_type}`,
                                badge: ev.severity,
                                badgeTone: isHigh ? "coral" : "cobalt",
                                findingType: "DRIFT",
                                findingId: ev.id,
                                summary: ev.title,
                                severity: ev.severity,
                                priority: ev.event_type,
                                evidenceSource: "Continuous Monitoring Scan-Diff Engine",
                                provenanceKind: "deterministic_rule",
                                provenanceNote:
                                  "Generated by deterministic field-by-field diff between stored scan snapshots.",
                                observations: [
                                  {
                                    label: "Previous Scan State",
                                    detail:
                                      Object.keys(ev.before_json || {}).length > 0
                                        ? JSON.stringify(ev.before_json)
                                        : "Not present in baseline snapshot",
                                  },
                                  {
                                    label: "Current Scan State",
                                    detail: JSON.stringify(ev.after_json || {}),
                                  },
                                ],
                                classificationExplanation: `Severity assigned by deterministic drift rule for ${ev.event_type}.`,
                                lastUpdated: ev.detected_at,
                                humanReviewStatus: "Not yet reviewed (automated drift alert)",
                                json: {
                                  before: ev.before_json,
                                  after: ev.after_json,
                                  previous_scan_id: ev.previous_scan_id,
                                  current_scan_id: ev.current_scan_id,
                                },
                              })
                            }
                            className="inline-flex min-h-[36px] shrink-0 items-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white px-3 text-[11px] font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] sm:h-7 sm:min-h-0 sm:px-2.5"
                          >
                            Diff
                          </button>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* 8. Third-Party Dependency Summary */}
              <div className="flex min-w-0 flex-col justify-between overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.09)] bg-white shadow-[0_1px_2px_rgba(10,22,40,0.04)] lg:col-span-5">
                <div>
                  <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[rgba(10,22,40,0.08)] px-5 py-4">
                    <div>
                      <p className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-[#3B4C66]">
                        TRANSITIVE SUPPLY CHAIN
                      </p>
                      <h2 className="mt-0.5 font-display text-base font-semibold text-[#0A1628]">
                        Third-Party Dependency Summary
                      </h2>
                    </div>
                    <Link
                      href="/supply-chain"
                      className="inline-flex h-8 items-center gap-1 rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] px-3 text-xs font-medium text-[#0038A8] transition-colors duration-200 hover:border-[#0038A8] hover:bg-white"
                    >
                      All Vendors <ArrowRight className="h-3.5 w-3.5" />
                    </Link>
                  </div>

                  {/* Compact 4-Metric Vendor Breakdown Strip (2x2 on narrow mobile, 4-col on sm+) */}
                  <div className="grid grid-cols-2 divide-x divide-y divide-[rgba(10,22,40,0.08)] border-b border-[rgba(10,22,40,0.08)] bg-[#F7F9FC]/60 sm:grid-cols-4 sm:divide-y-0">
                    <div className="px-3 py-3 text-center" title={`${vendorSummary.totalEndpoints} distinct endpoints`}>
                      <p className="font-mono text-[9px] uppercase text-[#3B4C66]">Total</p>
                      <p className="mt-0.5 font-display text-lg font-bold text-[#0A1628] tabular-nums">
                        {data ? vendorSummary.uniqueCount : NOT_AVAILABLE}
                      </p>
                    </div>
                    <div className="px-3 py-3 text-center">
                      <p className="font-mono text-[9px] uppercase text-[#3B4C66]">3rd-Party</p>
                      <p className="mt-0.5 font-display text-lg font-bold text-[#0038A8] tabular-nums">
                        {data ? vendorSummary.thirdPartyCount : NOT_AVAILABLE}
                      </p>
                    </div>
                    <div className="px-3 py-3 text-center">
                      <p className="font-mono text-[9px] uppercase text-[#3B4C66]">4th-Party</p>
                      <p className="mt-0.5 font-display text-lg font-bold text-[#0038A8] tabular-nums">
                        {data ? vendorSummary.fourthPartyCount : NOT_AVAILABLE}
                      </p>
                    </div>
                    <div className="px-3 py-3 text-center">
                      <p className="font-mono text-[9px] uppercase text-[#3B4C66]">No SRI</p>
                      <p
                        className={`mt-0.5 font-display text-lg font-bold tabular-nums ${
                          vendorSummary.missingSriCount > 0 ? "text-[#FF4D2E]" : "text-[#0A1628]"
                        }`}
                      >
                        {data ? vendorSummary.missingSriCount : NOT_AVAILABLE}
                      </p>
                    </div>
                  </div>

                  {loading && !data ? (
                    <div className="space-y-2.5 p-5">
                      {[1, 2, 3, 4].map((k) => (
                        <div key={k} className="h-10 animate-pulse rounded-xl bg-[#F7F9FC]" />
                      ))}
                    </div>
                  ) : vendorSummary.topVendors.length === 0 ? (
                    <div className="px-5 py-10 text-center">
                      <p className="text-sm font-medium text-[#0A1628]">
                        No external vendors observed
                      </p>
                      <p className="mt-1 text-xs text-[#3B4C66]">
                        Third-party SDKs, CDNs, and CNAME dependencies will appear here after scanning.
                      </p>
                    </div>
                  ) : (
                    <div className="divide-y divide-[rgba(10,22,40,0.08)]">
                      {vendorSummary.topVendors.map((v) => {
                        const isHighRisk = v.maxRiskScore >= 60;
                        return (
                          <div
                            key={v.key}
                            className="flex items-center justify-between gap-3 px-5 py-2.5 transition-colors duration-200 hover:bg-[#F7F9FC]/70"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <span title={v.vendor_name} className="truncate text-xs font-semibold text-[#0A1628]">
                                  {v.vendor_name}
                                </span>
                                <span
                                  className={`inline-flex h-5 shrink-0 items-center rounded-full px-2 font-mono text-[9px] font-semibold uppercase ${
                                    v.tier === "4th-Party"
                                      ? "bg-[#FFF1EE] text-[#D9381E]"
                                      : "bg-[#0038A8]/10 text-[#0038A8]"
                                  }`}
                                >
                                  {v.tier}
                                </span>
                                {v.missingSri ? (
                                  <ShieldAlert
                                    className="h-3.5 w-3.5 shrink-0 text-[#FF4D2E]"
                                    aria-label="Missing SRI hash"
                                  />
                                ) : (
                                  <ShieldCheck
                                    className="h-3.5 w-3.5 shrink-0 text-[#0038A8]/70"
                                    aria-label="No missing SRI detected"
                                  />
                                )}
                              </div>
                              <p className="mt-0.5 truncate font-mono text-[10px] text-[#3B4C66]">
                                {v.impactedAssets.length} bank asset(s) · {v.endpoints.length} endpoint(s)
                              </p>
                            </div>

                            <div className="flex shrink-0 items-center gap-2.5">
                              <span
                                className={`font-mono text-xs font-bold tabular-nums ${
                                  isHighRisk ? "text-[#FF4D2E]" : "text-[#0038A8]"
                                }`}
                              >
                                {formatFixed(v.maxRiskScore, 0)}
                              </span>
                              <Link
                                href={`/graph?simulate=${encodeURIComponent(v.primaryVendor.domain)}`}
                                className={`inline-flex h-7 items-center gap-1 rounded-full px-2.5 text-[11px] font-semibold transition-all duration-200 ${
                                  isHighRisk
                                    ? "bg-[#FF4D2E] text-white hover:bg-[#E03D20]"
                                    : "border border-slate-200 bg-white text-slate-700 hover:border-[#FF4D2E] hover:text-[#FF4D2E]"
                                }`}
                              >
                                <Flame className="h-3 w-3" />
                                Simulate
                              </Link>
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Compact Deep Cobalt Breach Simulator Footer Action */}
                <div className="flex items-center justify-between gap-3 border-t border-[rgba(10,22,40,0.08)] bg-[#001F6B] px-5 py-3 text-white">
                  <div className="min-w-0">
                    <p className="font-mono text-[10px] uppercase tracking-wider text-[#D6E4FF]">
                      WHAT-IF BREACH SIMULATOR
                    </p>
                    <p className="truncate text-xs font-medium text-white">
                      Trace 4th-party CDN &amp; SDK blast radius
                    </p>
                  </div>
                  <Link
                    href={
                      vendorSummary.topVendors[0]?.primaryVendor.domain
                        ? `/graph?simulate=${encodeURIComponent(vendorSummary.topVendors[0].primaryVendor.domain)}`
                        : "/graph"
                    }
                    className="inline-flex h-8 shrink-0 items-center gap-1.5 rounded-full bg-[#FF4D2E] px-3.5 text-xs font-semibold text-white transition-all duration-200 hover:bg-[#E03D20]"
                  >
                    Open Graph <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </div>
              </div>
            </section>
          </div>
        )}
      </div>
    </div>
  );
}
