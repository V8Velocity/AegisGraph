"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Plus, Minus, Search, ShieldCheck, Flame, ArrowUpDown, AlertTriangle, RefreshCw, RotateCcw } from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import { classifyDataSource, formatFixed, formatPercent } from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type { VulnerabilityItem } from "@/types/aegis";

const VERDICTS = [
  "All",
  "Likely Exploitable",
  "Needs Manual Review",
  "Mitigated by Edge/WAF",
  "Likely False Positive",
];

type SortMode = "action_priority" | "highest_epss";

const VERDICT_PRIORITY: Record<string, number> = {
  "Likely Exploitable": 1,
  "Needs Manual Review": 2,
  "Mitigated by Edge/WAF": 3,
  "Likely False Positive": 4,
};

export default function VulnerabilitiesPage() {
  const { loadingInit, backendOnline, selectedOrg, latestScan, scanMode, refreshToken, openEvidence } =
    useAegis();
  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [stats, setStats] = useState({
    total: 0,
    kev: 0,
    exploitable: 0,
    manualReview: 0,
    fp: 0,
    waf: 0,
  });
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [verdict, setVerdict] = useState("All");
  const [sortMode, setSortMode] = useState<SortMode>("action_priority");
  const [kevOnly, setKevOnly] = useState(false);
  const [minEpssPct, setMinEpssPct] = useState(0);
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const hasActiveFilters =
    verdict !== "All" || kevOnly || minEpssPct > 0 || search.trim().length > 0;
  const resetFilters = () => {
    setVerdict("All");
    setKevOnly(false);
    setMinEpssPct(0);
    setSearch("");
  };

  const fetchVulns = useCallback(async () => {
    if (!selectedOrg) {
      setItems([]);
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await aegisApi.listVulnerabilities({
        org_id: selectedOrg.id,
        ai_verdict: verdict === "All" ? undefined : verdict,
        is_cisa_kev: kevOnly ? true : undefined,
        min_epss: minEpssPct > 0 ? minEpssPct / 100 : undefined,
        limit: 200,
      });
      setItems(res.items);
      const derivedManualReview =
        typeof res.needs_manual_review_count === "number"
          ? res.needs_manual_review_count
          : res.items.filter((i) => i.ai_verdict === "Needs Manual Review").length;
      setStats({
        total: res.total,
        kev: res.cisa_kev_count,
        exploitable: res.likely_exploitable_count,
        manualReview: derivedManualReview,
        fp: res.false_positive_count,
        waf: res.mitigated_by_waf_count,
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load vulnerabilities.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrg, verdict, kevOnly, minEpssPct]);

  useEffect(() => {
    void fetchVulns();
  }, [fetchVulns, refreshToken]);

  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  const sortedItems = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? items.filter((v) => {
          const host = String(
            (v.evidence_json?.asset_context_snapshot as Record<string, unknown> | undefined)
              ?.hostname || ""
          ).toLowerCase();
          const product = String(v.evidence_json?.product_name || "").toLowerCase();
          const version = String(v.evidence_json?.raw_version || "").toLowerCase();
          return (
            v.cve_id.toLowerCase().includes(q) ||
            host.includes(q) ||
            product.includes(q) ||
            version.includes(q) ||
            v.ai_reasoning.toLowerCase().includes(q)
          );
        })
      : [...items];
    list.sort((a, b) => {
      if (sortMode === "action_priority") {
        const rankA = VERDICT_PRIORITY[a.ai_verdict] ?? 5;
        const rankB = VERDICT_PRIORITY[b.ai_verdict] ?? 5;
        if (rankA !== rankB) return rankA - rankB;
        if (a.is_cisa_kev !== b.is_cisa_kev) return a.is_cisa_kev ? -1 : 1;
        const epssDiff = (b.epss_score ?? -1) - (a.epss_score ?? -1);
        if (epssDiff !== 0) return epssDiff;
        const cvssDiff = (b.cvss_score ?? -1) - (a.cvss_score ?? -1);
        if (cvssDiff !== 0) return cvssDiff;
        return a.cve_id.localeCompare(b.cve_id);
      }

      // Highest EPSS mode
      const epssDiff = (b.epss_score ?? -1) - (a.epss_score ?? -1);
      if (epssDiff !== 0) return epssDiff;
      if (a.is_cisa_kev !== b.is_cisa_kev) return a.is_cisa_kev ? -1 : 1;
      const cvssDiff = (b.cvss_score ?? -1) - (a.cvss_score ?? -1);
      if (cvssDiff !== 0) return cvssDiff;
      return a.cve_id.localeCompare(b.cve_id);
    });
    return list;
  }, [items, sortMode, search]);

  return (
    <div className="bg-white pb-16 pt-8">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-4 border-b border-[rgba(10,22,40,0.10)] pb-6 lg:flex-row lg:items-end">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                03 · TWO-STAGE CVE APPLICABILITY TRIAGE
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px] lg:text-[36px]">
              Vulnerability Intelligence
            </h1>
          </div>
          <div className="flex flex-wrap items-center gap-4 font-mono text-xs text-[#3B4C66] tabular-nums">
            <span className="whitespace-nowrap">
              EXPLOITABLE: <strong className="text-[#FF4D2E]">{stats.exploitable}</strong>
            </span>
            <span className="whitespace-nowrap">
              MANUAL REVIEW: <strong className="text-[#0038A8]">{stats.manualReview}</strong>
            </span>
            <span className="whitespace-nowrap">
              WAF MITIGATED: <strong className="text-[#0038A8]">{stats.waf}</strong>
            </span>
            <span className="whitespace-nowrap">
              FALSE POSITIVES: <strong className="text-[#0A1628]">{stats.fp}</strong>
            </span>
            <span className="text-[rgba(10,22,40,0.20)]">|</span>
            <span className="whitespace-nowrap">
              CISA KEV: <strong className="text-[#FF4D2E]">{stats.kev}</strong>
            </span>
            <span className="whitespace-nowrap">
              {hasActiveFilters ? "SHOWING:" : "TOTAL:"}{" "}
              <strong className="text-[#0A1628]">
                {search.trim() ? sortedItems.length : stats.total}
              </strong>
            </span>
          </div>
        </div>

        {loadingInit ? (
          <div className="mt-8 space-y-3">
            {[1, 2, 3, 4].map((k) => (
              <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
            ))}
          </div>
        ) : !backendOnline || !selectedOrg ? (
          <div className="mt-8">
            <EmptyStateBanner />
          </div>
        ) : (
          <>
            {/* Filters & Sort Controls */}
            <div className="mt-6 flex flex-col gap-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4 xl:flex-row xl:items-center xl:justify-between">
              <div className="flex flex-nowrap items-center gap-2 overflow-x-auto no-scrollbar -mx-1 px-1 pb-1 sm:flex-wrap sm:overflow-visible sm:pb-0">
                {VERDICTS.map((v) => (
                  <button
                    key={v}
                    type="button"
                    aria-pressed={verdict === v}
                    onClick={() => setVerdict(v)}
                    className={`inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full px-3.5 text-xs font-medium transition-all duration-200 ${
                      verdict === v
                        ? v === "Likely Exploitable"
                          ? "bg-[#FF4D2E] text-white"
                          : "bg-[#0038A8] text-white"
                        : "border border-[rgba(10,22,40,0.10)] bg-white text-[#3B4C66] hover:border-[#0038A8]/30 hover:text-[#0A1628]"
                    }`}
                  >
                    {v}
                  </button>
                ))}
              </div>

              <div className="flex w-full flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center xl:w-auto">
                <div className="relative w-full sm:w-52">
                  <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#3B4C66]" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search CVE, host, tech..."
                    aria-label="Search vulnerabilities by CVE ID, hostname, or product"
                    className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white pl-9 pr-4 text-xs text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9"
                  />
                </div>

                {/* Compact Sort Toggle: Action Priority | Highest EPSS */}
                <div
                  role="group"
                  aria-label="Sort vulnerabilities"
                  className="inline-flex h-10 w-full items-center justify-between gap-1 rounded-full border border-[rgba(10,22,40,0.12)] bg-white p-0.5 pl-3 text-xs sm:h-9 sm:w-auto"
                >
                  <span className="inline-flex items-center gap-1 font-medium text-[#3B4C66]">
                    <ArrowUpDown className="h-3 w-3" />
                    Sort:
                  </span>
                  <button
                    type="button"
                    aria-pressed={sortMode === "action_priority"}
                    onClick={() => setSortMode("action_priority")}
                    className={`inline-flex h-8 items-center whitespace-nowrap rounded-full px-3 text-xs font-medium transition-all duration-200 ${
                      sortMode === "action_priority"
                        ? "bg-[#0038A8] text-white"
                        : "text-[#3B4C66] hover:text-[#0A1628]"
                    }`}
                  >
                    Action Priority
                  </button>
                  <button
                    type="button"
                    aria-pressed={sortMode === "highest_epss"}
                    onClick={() => setSortMode("highest_epss")}
                    className={`inline-flex h-8 items-center whitespace-nowrap rounded-full px-3 text-xs font-medium transition-all duration-200 ${
                      sortMode === "highest_epss"
                        ? "bg-[#0038A8] text-white"
                        : "text-[#3B4C66] hover:text-[#0A1628]"
                    }`}
                  >
                    Highest EPSS
                  </button>
                </div>

                <label className="inline-flex cursor-pointer items-center gap-2 whitespace-nowrap text-xs font-medium text-[#0A1628]">
                  <input
                    type="checkbox"
                    checked={kevOnly}
                    onChange={(e) => setKevOnly(e.target.checked)}
                    className="h-3.5 w-3.5 accent-[#FF4D2E]"
                  />
                  CISA KEV Only
                </label>

                <div className="flex items-center gap-2 font-mono text-xs text-[#3B4C66]">
                  <span className="whitespace-nowrap">Min EPSS:</span>
                  <input
                    type="range"
                    min={0}
                    max={95}
                    step={5}
                    value={minEpssPct}
                    onChange={(e) => setMinEpssPct(Number(e.target.value))}
                    aria-label="Minimum EPSS percentage"
                    className="w-24 accent-[#0038A8]"
                  />
                  <span className="w-9 font-semibold text-[#0038A8] tabular-nums">{minEpssPct}%</span>
                </div>

                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] hover:border-[#0038A8] hover:text-[#0038A8]"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset
                  </button>
                )}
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
                  onClick={() => void fetchVulns()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm hover:bg-[#FF4D2E] hover:text-white"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
              </div>
            )}

            {loading ? (
              <div className="mt-8 space-y-3">
                {[1, 2, 3, 4].map((k) => (
                  <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
                ))}
              </div>
            ) : sortedItems.length === 0 ? (
              <div className="py-14 text-center">
                <p className="font-mono text-xs text-[#3B4C66]">
                  No vulnerabilities match the selected criteria.
                </p>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-3 inline-flex h-8 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] px-3.5 text-xs font-medium text-[#0038A8] hover:border-[#0038A8]"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              <div className="mt-6 divide-y divide-[rgba(10,22,40,0.10)] border-y border-[rgba(10,22,40,0.10)]">
                {sortedItems.map((vuln) => {
                  const isOpen = expandedId === vuln.id;
                  const isExp = vuln.ai_verdict === "Likely Exploitable";
                  const isFp = vuln.ai_verdict === "Likely False Positive";
                  const host = String(
                    (vuln.evidence_json?.asset_context_snapshot as Record<string, unknown> | undefined)
                      ?.hostname || ""
                  );
                  const product = String(vuln.evidence_json?.product_name || "");
                  const version = String(vuln.evidence_json?.raw_version || "");

                  return (
                    <div key={vuln.id} className="ui-row-interactive rounded-xl px-1 py-4 sm:-mx-4 sm:px-4 sm:py-3.5">
                      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedId(isOpen ? null : vuln.id)}
                          className="flex min-w-0 flex-1 items-start gap-3 text-left"
                        >
                          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors duration-200 hover:border-[#0038A8]">
                            {isOpen ? <Minus className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                          </span>

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
                              <span className="font-mono text-sm font-semibold text-[#0A1628]">
                                {vuln.cve_id}
                              </span>
                              <span
                                className={`inline-flex h-6 items-center rounded-full px-2.5 font-mono text-[10px] font-semibold uppercase ${
                                  isExp
                                    ? "bg-[#FF4D2E] text-white"
                                    : isFp
                                      ? "bg-[#F7F9FC] text-[#3B4C66] ring-1 ring-[rgba(10,22,40,0.08)]"
                                      : "bg-[#0038A8]/10 text-[#0038A8]"
                                }`}
                              >
                                {vuln.ai_verdict}
                              </span>
                              {vuln.is_cisa_kev && (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-[#FFF1EE] px-2.5 font-mono text-[10px] font-semibold uppercase text-[#D9381E]">
                                  <Flame className="h-3 w-3" />
                                  CISA KEV
                                </span>
                              )}
                              {host && (
                                <span className="break-all font-mono text-xs text-[#3B4C66] sm:break-words">
                                  {host} · {product} {version}
                                </span>
                              )}
                            </div>
                            <p className="mt-1 line-clamp-2 text-sm text-[#3B4C66]">
                              {vuln.ai_reasoning}
                            </p>
                          </div>
                        </button>

                        <div className="flex shrink-0 items-center justify-between gap-3 border-t border-[rgba(10,22,40,0.06)] pt-2.5 md:justify-end md:gap-4 md:border-t-0 md:pt-0">
                          <div className="font-mono text-xs tabular-nums md:text-right">
                            <span className="text-[#3B4C66]">CVSS </span>
                            <strong className="text-[#0A1628]">
                              {formatFixed(vuln.cvss_score, 1)}
                            </strong>
                            <span className="mx-2 text-[#3B4C66]">·</span>
                            <span className="text-[#3B4C66]">EPSS </span>
                            <strong
                              className={
                                (vuln.epss_score || 0) >= 0.5
                                  ? "text-[#FF4D2E]"
                                  : "text-[#0038A8]"
                              }
                            >
                              {formatPercent(vuln.epss_score, { isRatio: true, decimals: 1 })}
                            </strong>
                          </div>

                          <button
                            type="button"
                            onClick={() => {
                              const judgeProvider = String(
                                vuln.evidence_json?.judge_provider || "deterministic_local"
                              );
                              const isModel =
                                judgeProvider === "gemini" || judgeProvider === "openai";
                              const feedSource = String(
                                vuln.evidence_json?.feed_source || "NVD 2.0 / EPSS / CISA KEV"
                              );
                              const matchedCpe = String(vuln.evidence_json?.matched_cpe || "");
                              openEvidence({
                                title: `${vuln.cve_id} — ${vuln.ai_verdict}`,
                                subtitle: `${host} · ${product} ${version}`.trim(),
                                badge: vuln.is_cisa_kev ? "CISA KEV" : vuln.cvss_severity || "CVE",
                                badgeTone: isExp || vuln.is_cisa_kev ? "coral" : "cobalt",
                                findingType: "CVE",
                                findingId: vuln.id,
                                ownerTeam: "AppSec",
                                summary: vuln.raw_description,
                                severity: vuln.cvss_severity || vuln.ai_verdict,
                                priority: `${vuln.is_cisa_kev ? "CISA KEV · " : ""}CVSS ${formatFixed(vuln.cvss_score, 1)} · EPSS ${formatPercent(vuln.epss_score, { isRatio: true, decimals: 1 })}`,
                                confidence: vuln.ai_confidence,
                                evidenceSource: `${feedSource} · Triage: ${judgeProvider}`,
                                provenanceKind: isModel
                                  ? "model_prediction"
                                  : "deterministic_rule",
                                provenanceNote: isModel
                                  ? `Contextual applicability verdict generated by configured LLM provider (${judgeProvider}) using stored passive telemetry.`
                                  : "Contextual applicability verdict computed deterministically from stored CPE, OS hints, WAF headers, EPSS, and CISA KEV rules.",
                                observations: [
                                  ...(matchedCpe
                                    ? [
                                        {
                                          label: "Matched CPE 2.3",
                                          detail: matchedCpe,
                                          source: `${product} ${version}`.trim(),
                                        },
                                      ]
                                    : []),
                                  ...vuln.mitigating_controls_json.map((ctrl, idx) => ({
                                    label: `Observed Mitigating Control #${idx + 1}`,
                                    detail: ctrl,
                                    source: host || undefined,
                                  })),
                                ],
                                classificationExplanation: vuln.ai_reasoning,
                                scoreBreakdownItems: [
                                  {
                                    label: "CVSS Base Score",
                                    value: formatFixed(vuln.cvss_score, 1),
                                    detail: vuln.cvss_severity || undefined,
                                    tone:
                                      (vuln.cvss_score || 0) >= 7 ? "coral" : "cobalt",
                                  },
                                  {
                                    label: "FIRST EPSS Probability",
                                    value: formatPercent(vuln.epss_score, {
                                      isRatio: true,
                                      decimals: 1,
                                    }),
                                    detail:
                                      typeof vuln.epss_percentile === "number"
                                        ? `Percentile: ${formatPercent(vuln.epss_percentile, { isRatio: true, decimals: 1 })}`
                                        : undefined,
                                    tone:
                                      (vuln.epss_score || 0) >= 0.5 ? "coral" : "cobalt",
                                  },
                                  {
                                    label: "CISA KEV Status",
                                    value: vuln.is_cisa_kev ? "LISTED" : "Not listed",
                                    tone: vuln.is_cisa_kev ? "coral" : "neutral",
                                  },
                                ],
                                remediation: vuln.remediation_steps,
                                lastUpdated: vuln.last_seen,
                                humanReviewStatus:
                                  vuln.ai_verdict === "Needs Manual Review"
                                    ? "Needs Manual Review (flagged by triage)"
                                    : "Not yet reviewed (automated triage)",
                                json: {
                                  cvss_score: vuln.cvss_score,
                                  epss_score: vuln.epss_score,
                                  mitigating_controls: vuln.mitigating_controls_json,
                                  evidence: vuln.evidence_json,
                                  raw_description: vuln.raw_description,
                                },
                              });
                            }}
                            className="inline-flex min-h-[40px] items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-4 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] md:h-9 md:min-h-0 md:px-3.5"
                          >
                            Evidence
                          </button>
                        </div>
                      </div>

                      {isOpen && (
                        <div className="mt-4 grid grid-cols-1 gap-4 pl-0 md:pl-11 lg:grid-cols-3">
                          <div className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              Triage Reasoning ({formatPercent(vuln.ai_confidence, { isRatio: true, decimals: 0 })} Conf)
                            </p>
                            <p className="mt-2 text-xs leading-relaxed text-[#0A1628]">
                              {vuln.ai_reasoning}
                            </p>
                          </div>

                          <div className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              Observed Mitigating Controls
                            </p>
                            {vuln.mitigating_controls_json.length === 0 ? (
                              <p className="mt-2 font-mono text-xs text-[#FF4D2E]">
                                None observed — direct exposure path.
                              </p>
                            ) : (
                              <ul className="mt-2 space-y-1.5">
                                {vuln.mitigating_controls_json.map((ctrl, idx) => (
                                  <li key={idx} className="flex items-start gap-2 text-xs text-[#0A1628]">
                                    <ShieldCheck className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#0038A8]" />
                                    <span>{ctrl}</span>
                                  </li>
                                ))}
                              </ul>
                            )}
                          </div>

                          <div className="rounded-xl border border-[#0038A8]/20 bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              Actionable Remediation
                            </p>
                            <p className="mt-2 text-xs leading-relaxed text-[#0A1628]">
                              {vuln.remediation_steps}
                            </p>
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
