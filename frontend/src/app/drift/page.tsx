"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Plus, Minus, GitBranch, RefreshCw, AlertTriangle, RotateCcw, Search } from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import { classifyDataSource, formatDateTime } from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type { DriftEventItem } from "@/types/aegis";

const EVENT_TYPES = [
  "All",
  "NEW_SHADOW_ASSET",
  "EXPOSED_NON_PROD",
  "NEW_API",
  "TECH_VERSION_DRIFT",
  "NEW_CVE",
  "CERT_EXPIRING",
  "NEW_THIRD_PARTY",
  "CSP_WEAKENED",
];

const SEVERITY_PRIORITY: Record<string, number> = {
  CRITICAL: 1,
  HIGH: 2,
  MEDIUM: 3,
  LOW: 4,
  INFO: 5,
};

export default function DriftPage() {
  const {
    loadingInit,
    backendOnline,
    selectedOrg,
    latestScan,
    scanMode,
    refreshToken,
    isScanning,
    triggerScan,
    loadAuBankDemo,
    notify,
    refreshWorkspace,
    openEvidence,
  } = useAegis();

  const [events, setEvents] = useState<DriftEventItem[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [diffing, setDiffing] = useState(false);
  const [typeFilter, setTypeFilter] = useState("All");
  const [sevFilter, setSevFilter] = useState("All");
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const hasActiveFilters =
    typeFilter !== "All" || sevFilter !== "All" || search.trim().length > 0;
  const resetFilters = () => {
    setTypeFilter("All");
    setSevFilter("All");
    setSearch("");
  };

  const fetchDrift = useCallback(async () => {
    if (!selectedOrg) {
      setEvents([]);
      setTotal(0);
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await aegisApi.getDriftTimeline(selectedOrg.id, {
        event_type: typeFilter === "All" ? undefined : typeFilter,
        severity: sevFilter === "All" ? undefined : sevFilter,
        limit: 200,
      });
      setEvents(res.items);
      setTotal(res.total);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load drift timeline.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrg, typeFilter, sevFilter]);

  useEffect(() => {
    void fetchDrift();
  }, [fetchDrift, refreshToken]);

  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  const sortedEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = q
      ? events.filter(
          (ev) =>
            ev.title.toLowerCase().includes(q) ||
            ev.event_type.toLowerCase().includes(q) ||
            ev.severity.toLowerCase().includes(q)
        )
      : [...events];
    list.sort((a, b) => {
      const rankA = SEVERITY_PRIORITY[a.severity.toUpperCase()] ?? 6;
      const rankB = SEVERITY_PRIORITY[b.severity.toUpperCase()] ?? 6;
      if (rankA !== rankB) return rankA - rankB;
      const timeDiff = new Date(b.detected_at).getTime() - new Date(a.detected_at).getTime();
      if (timeDiff !== 0) return timeDiff;
      return a.event_type.localeCompare(b.event_type);
    });
    return list;
  }, [events, search]);

  const handleManualDiff = async () => {
    if (!selectedOrg) return;
    setDiffing(true);
    try {
      const res = await aegisApi.triggerDriftDiff(selectedOrg.id);
      notify(`Scan-over-scan diff recomputed: ${res.total} drift events recorded.`, "cobalt");
      await refreshWorkspace();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Drift diff failed", "coral");
    } finally {
      setDiffing(false);
    }
  };

  return (
    <div className="bg-white pb-16 pt-8">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-4 border-b border-[rgba(10,22,40,0.10)] pb-6 lg:flex-row lg:items-end">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                05 · CONTINUOUS MONITORING &amp; SCAN-DIFF TIMELINE
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px] lg:text-[36px]">
              What Changed Today
            </h1>
          </div>

          {selectedOrg && (
            <div className="grid w-full grid-cols-2 gap-2 sm:flex sm:w-auto sm:flex-wrap sm:items-center">
              <button
                type="button"
                disabled={isScanning}
                onClick={() => {
                  if (selectedOrg.primary_domains.includes("demo-bank.sandbox.local")) {
                    void loadAuBankDemo();
                  } else {
                    void triggerScan({ mode: "snapshot_replay", snapshotVariant: "drift_demo" });
                  }
                }}
                className="inline-flex h-10 w-full items-center justify-center gap-1.5 whitespace-nowrap rounded-full bg-[#0038A8] px-3.5 text-xs font-semibold text-white transition-all duration-200 hover:bg-[#002884] hover:shadow-sm active:scale-[0.98] disabled:opacity-50 sm:h-9 sm:w-auto sm:px-4"
              >
                <GitBranch className="h-3.5 w-3.5 shrink-0" />
                Day-2 Drift Scan
              </button>
              <button
                type="button"
                disabled={diffing}
                onClick={() => void handleManualDiff()}
                className="inline-flex h-10 w-full items-center justify-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] sm:h-9 sm:w-auto sm:px-4"
              >
                <RefreshCw className={`h-3.5 w-3.5 shrink-0 ${diffing ? "animate-spin" : ""}`} />
                Recompute Diff
              </button>
            </div>
          )}
        </div>

        {loadingInit ? (
          <div className="mt-8 space-y-3">
            {[1, 2, 3].map((k) => (
              <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
            ))}
          </div>
        ) : !backendOnline || !selectedOrg ? (
          <div className="mt-8">
            <EmptyStateBanner />
          </div>
        ) : (
          <>
            <div className="mt-6 flex flex-col gap-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4 xl:flex-row xl:items-center xl:justify-between">
              <div className="flex flex-nowrap items-center gap-2 overflow-x-auto no-scrollbar -mx-1 px-1 pb-1 sm:flex-wrap sm:overflow-visible sm:pb-0">
                {EVENT_TYPES.map((t) => (
                  <button
                    key={t}
                    type="button"
                    aria-pressed={typeFilter === t}
                    onClick={() => setTypeFilter(t)}
                    className={`inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full px-3 font-mono text-[10px] font-medium transition-all duration-200 ${
                      typeFilter === t
                        ? "bg-[#0038A8] text-white"
                        : "border border-[rgba(10,22,40,0.10)] bg-white text-[#3B4C66] hover:border-[#0038A8]/30 hover:text-[#0A1628]"
                    }`}
                  >
                    {t}
                  </button>
                ))}
              </div>

              <div className="flex w-full flex-col gap-2 font-mono text-xs sm:flex-row sm:flex-wrap sm:items-center xl:w-auto">
                <div className="relative w-full sm:w-48">
                  <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#3B4C66]" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search drift events..."
                    aria-label="Search drift events by title or type"
                    className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white pl-9 pr-4 font-sans text-xs text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9"
                  />
                </div>
                <select
                  value={sevFilter}
                  onChange={(e) => setSevFilter(e.target.value)}
                  aria-label="Filter drift events by severity"
                  className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9 sm:w-auto"
                >
                  {["All", "Critical", "High", "Medium", "Low", "Info"].map((s) => (
                    <option key={s} value={s}>
                      Severity: {s}
                    </option>
                  ))}
                </select>
                <span className="text-[#3B4C66] tabular-nums">
                  {hasActiveFilters ? "SHOWING:" : "EVENTS:"}{" "}
                  <strong className="text-[#0A1628]">
                    {search.trim() ? sortedEvents.length : total}
                  </strong>
                </span>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-8 items-center gap-1 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] hover:border-[#0038A8] hover:text-[#0038A8]"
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
                  onClick={() => void fetchDrift()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm hover:bg-[#FF4D2E] hover:text-white"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
              </div>
            )}

            {loading ? (
              <div className="mt-8 space-y-3">
                {[1, 2, 3].map((k) => (
                  <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
                ))}
              </div>
            ) : sortedEvents.length === 0 ? (
              <div className="mt-10 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-10 text-center">
                <p className="text-sm text-[#4A5B75]">
                  {hasActiveFilters ? (
                    "No drift events match the active filters."
                  ) : (
                    <>
                      No drift events recorded yet. Trigger{" "}
                      <strong className="text-[#0A1628]">Run Day-2 Drift Scan</strong> above to
                      compare consecutive scans.
                    </>
                  )}
                </p>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-3 inline-flex h-8 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0038A8] hover:border-[#0038A8]"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              <div className="mt-6 divide-y divide-[rgba(10,22,40,0.10)] border-y border-[rgba(10,22,40,0.10)]">
                {sortedEvents.map((ev) => {
                  const isOpen = expandedId === ev.id;
                  const isHigh = ev.severity === "Critical" || ev.severity === "High";
                  return (
                    <div key={ev.id} className="ui-row-interactive rounded-xl px-1 py-4 sm:-mx-4 sm:px-4 sm:py-3.5">
                      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedId(isOpen ? null : ev.id)}
                          className="flex min-w-0 flex-1 items-start gap-3 text-left"
                        >
                          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors duration-200 hover:border-[#0038A8]">
                            {isOpen ? <Minus className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                          </span>
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`inline-flex h-6 items-center rounded-full px-2.5 font-mono text-[10px] font-semibold uppercase ${
                                  isHigh
                                    ? "bg-[#FFF1EE] text-[#D9381E]"
                                    : "bg-[#0038A8]/10 text-[#0038A8]"
                                }`}
                              >
                                {ev.severity}
                              </span>
                              <span className="font-mono text-xs font-semibold text-[#0038A8]">
                                {ev.event_type}
                              </span>
                            </div>
                            <p className="mt-1.5 break-words font-display text-[15px] font-semibold text-[#0A1628]">
                              {ev.title}
                            </p>
                          </div>
                        </button>

                        <div className="flex shrink-0 items-center justify-between gap-3 border-t border-[rgba(10,22,40,0.06)] pt-2.5 md:justify-end md:border-t-0 md:pt-0">
                          <span className="font-mono text-xs text-[#3B4C66]">
                            {formatDateTime(ev.detected_at)}
                          </span>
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
                                  "Generated deterministically by comparing consecutive stored scan snapshots.",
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
                                classificationExplanation: `Assigned ${ev.severity} severity by deterministic drift classification rules for ${ev.event_type}.`,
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
                            className="inline-flex min-h-[40px] items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-4 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] md:h-9 md:min-h-0 md:px-3.5"
                          >
                            Evidence
                          </button>
                        </div>
                      </div>

                      {isOpen && (
                        <div className="mt-4 grid grid-cols-1 gap-4 pl-0 md:grid-cols-2 md:pl-11">
                          <div className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#4A5B75]">
                              Before (Previous Scan)
                            </p>
                            <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-[#0A1628]">
                              {JSON.stringify(ev.before_json, null, 2)}
                            </pre>
                          </div>
                          <div className="rounded-xl border border-[#FF4D2E]/25 bg-[#FFF1EE]/40 p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#FF4D2E]">
                              After (Current Scan)
                            </p>
                            <pre className="mt-2 overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-[#0A1628]">
                              {JSON.stringify(ev.after_json, null, 2)}
                            </pre>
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
