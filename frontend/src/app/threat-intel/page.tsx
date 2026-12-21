"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Plus,
  Minus,
  ShieldCheck,
  ShieldAlert,
  CheckCircle2,
  XCircle,
  Search,
  AlertTriangle,
  RefreshCw,
  RotateCcw,
  Clock,
  Globe,
  Link2,
  Lock,
} from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import {
  classifyDataSource,
  formatDateTime,
  formatPercent,
  NOT_AVAILABLE,
} from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type {
  ThreatIntelLeadItem,
  ThreatIntelVerificationStatus,
} from "@/types/aegis";

type FilterTabId = "all" | "darkweb_leaks" | "ioc" | "vendor_advisories" | "oss_risk";

const FILTER_TABS: Array<{
  id: FilterTabId;
  label: string;
  categories?: string[];
}> = [
  { id: "all", label: "All Leads" },
  {
    id: "darkweb_leaks",
    label: "Dark-Web & Leaks",
    categories: ["LAWFUL_LEAK_MENTION", "PUBLIC_CODE_EXPOSURE"],
  },
  { id: "ioc", label: "IOC Reputation", categories: ["IOC_REPUTATION"] },
  {
    id: "vendor_advisories",
    label: "Vendor Advisories",
    categories: ["VENDOR_ADVISORY", "RANSOMWARE_ADVISORY"],
  },
  { id: "oss_risk", label: "OSS & License Risks", categories: ["OSS_SUPPLY_RISK"] },
];

const CATEGORY_LABELS: Record<string, string> = {
  IOC_REPUTATION: "IOC REPUTATION",
  LAWFUL_LEAK_MENTION: "LAWFUL LEAK LEAD",
  PUBLIC_CODE_EXPOSURE: "PUBLIC CODE EXPOSURE",
  RANSOMWARE_ADVISORY: "RANSOMWARE ADVISORY",
  VENDOR_ADVISORY: "VENDOR ADVISORY",
  OSS_SUPPLY_RISK: "OSS SUPPLY RISK",
};

export default function ThreatIntelPage() {
  const {
    loadingInit,
    backendOnline,
    selectedOrg,
    latestScan,
    scanMode,
    refreshToken,
    openEvidence,
    notify,
    refreshWorkspace,
  } = useAegis();

  const [items, setItems] = useState<ThreatIntelLeadItem[]>([]);
  const [counts, setCounts] = useState({
    total: 0,
    uncorroborated: 0,
    confirmed: 0,
    dismissed: 0,
  });
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [updatingId, setUpdatingId] = useState<string | null>(null);

  const [activeTab, setActiveTab] = useState<FilterTabId>("all");
  const [statusFilter, setStatusFilter] = useState("All");
  const [sevFilter, setSevFilter] = useState("All");
  const [search, setSearch] = useState("");
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const hasActiveFilters =
    activeTab !== "all" ||
    statusFilter !== "All" ||
    sevFilter !== "All" ||
    search.trim().length > 0;

  const resetFilters = () => {
    setActiveTab("all");
    setStatusFilter("All");
    setSevFilter("All");
    setSearch("");
  };

  const fetchLeads = useCallback(async () => {
    if (!selectedOrg) {
      setItems([]);
      setCounts({ total: 0, uncorroborated: 0, confirmed: 0, dismissed: 0 });
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await aegisApi.listThreatIntel({
        org_id: selectedOrg.id,
        limit: 200,
      });
      setItems(res.items);
      setCounts({
        total: res.total,
        uncorroborated: res.uncorroborated_count,
        confirmed: res.confirmed_count,
        dismissed: res.dismissed_count,
      });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load threat intelligence leads.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrg]);

  useEffect(() => {
    void fetchLeads();
  }, [fetchLeads, refreshToken]);

  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  const filteredItems = useMemo(() => {
    const tabMeta = FILTER_TABS.find((t) => t.id === activeTab);
    const q = search.trim().toLowerCase();

    return items.filter((lead) => {
      if (tabMeta?.categories && !tabMeta.categories.includes(lead.category)) {
        return false;
      }
      if (statusFilter !== "All" && lead.verification_status !== statusFilter) {
        return false;
      }
      if (sevFilter !== "All" && lead.severity.toUpperCase() !== sevFilter.toUpperCase()) {
        return false;
      }
      if (q) {
        const match =
          lead.title.toLowerCase().includes(q) ||
          lead.indicator_value.toLowerCase().includes(q) ||
          lead.source_name.toLowerCase().includes(q) ||
          lead.safe_excerpt.toLowerCase().includes(q) ||
          (lead.asset_hostname || "").toLowerCase().includes(q) ||
          (lead.vendor_name || "").toLowerCase().includes(q);
        if (!match) return false;
      }
      return true;
    });
  }, [items, activeTab, statusFilter, sevFilter, search]);

  const handleStatusChange = async (
    lead: ThreatIntelLeadItem,
    nextStatus: ThreatIntelVerificationStatus
  ) => {
    setUpdatingId(lead.id);
    try {
      const rationale =
        nextStatus === "ANALYST_CONFIRMED"
          ? "Corroborated by SOC analyst during external attack surface triage."
          : nextStatus === "DISMISSED"
            ? "Dismissed by SOC analyst — no active impact confirmed."
            : "Returned to uncorroborated lead queue for further review.";
      const updated = await aegisApi.updateThreatIntelStatus(lead.id, {
        verification_status: nextStatus,
        rationale,
      });
      setItems((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
      setCounts((prev) => {
        const next = { ...prev };
        if (lead.verification_status === "UNCORROBORATED_LEAD") next.uncorroborated -= 1;
        if (lead.verification_status === "ANALYST_CONFIRMED") next.confirmed -= 1;
        if (lead.verification_status === "DISMISSED") next.dismissed -= 1;
        if (nextStatus === "UNCORROBORATED_LEAD") next.uncorroborated += 1;
        if (nextStatus === "ANALYST_CONFIRMED") next.confirmed += 1;
        if (nextStatus === "DISMISSED") next.dismissed += 1;
        return next;
      });
      notify(
        nextStatus === "ANALYST_CONFIRMED"
          ? "Lead confirmed by analyst — B-RISC risk prioritization updated."
          : nextStatus === "DISMISSED"
            ? "Lead dismissed and archived from active escalation."
            : "Lead reset to uncorroborated status.",
        nextStatus === "ANALYST_CONFIRMED" ? "coral" : "cobalt"
      );
      await refreshWorkspace();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to update lead status.", "coral");
    } finally {
      setUpdatingId(null);
    }
  };

  return (
    <div className="bg-white pb-16 pt-8">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        {/* Mandatory Lawful Banking Governance Banner */}
        <div
          role="region"
          aria-label="Lawful threat intelligence governance notice"
          className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#0038A8]/20 bg-[#001F6B] px-5 py-3 text-white shadow-sm"
        >
          <div className="flex items-center gap-2.5">
            <Lock className="h-4 w-4 shrink-0 text-[#FF4D2E]" />
            <p className="font-mono text-[11px] font-semibold uppercase tracking-[0.10em] text-white">
              LAWFUL SOURCES ONLY · LEADS TREATED AS UNCORROBORATED UNTIL ANALYST REVIEW · CREDENTIALS REDACTED
            </p>
          </div>
          <span className="inline-flex h-6 shrink-0 items-center rounded-full border border-white/20 bg-white/10 px-2.5 font-mono text-[10px] font-medium uppercase text-[#D6E4FF]">
            WORKSTREAMS D · E · F
          </span>
        </div>

        {/* Workspace Header */}
        <div className="flex flex-col justify-between gap-4 border-b border-[rgba(10,22,40,0.10)] pb-6 lg:flex-row lg:items-end">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                06 · THREAT INTELLIGENCE, LEAK LEADS &amp; VENDOR ADVISORIES
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px] lg:text-[36px]">
              Threat Intelligence &amp; Leak Leads
            </h1>
          </div>

          <div className="flex flex-wrap items-center gap-4 font-mono text-xs text-[#3B4C66] tabular-nums">
            <span className="whitespace-nowrap">
              UNCORROBORATED: <strong className="text-amber-700">{counts.uncorroborated}</strong>
            </span>
            <span className="whitespace-nowrap">
              CONFIRMED: <strong className="text-[#FF4D2E]">{counts.confirmed}</strong>
            </span>
            <span className="whitespace-nowrap">
              DISMISSED: <strong className="text-[#3B4C66]">{counts.dismissed}</strong>
            </span>
            <span className="text-[rgba(10,22,40,0.20)]">|</span>
            <span className="whitespace-nowrap">
              {hasActiveFilters ? "SHOWING:" : "TOTAL:"}{" "}
              <strong className="text-[#0A1628]">
                {hasActiveFilters ? filteredItems.length : counts.total}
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
            {/* Filter Tabs & Controls */}
            <div className="mt-6 space-y-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4">
              <div className="flex flex-col justify-between gap-2 sm:flex-row sm:items-center">
                <div
                  role="tablist"
                  aria-label="Threat intelligence categories"
                  className="flex flex-nowrap items-center gap-2 overflow-x-auto no-scrollbar -mx-1 px-1 pb-1 sm:flex-wrap sm:overflow-visible sm:pb-0"
                >
                  {FILTER_TABS.map((tab) => {
                    const active = activeTab === tab.id;
                    const count = tab.categories
                      ? items.filter((i) => tab.categories!.includes(i.category)).length
                      : items.length;
                    return (
                      <button
                        key={tab.id}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => setActiveTab(tab.id)}
                        className={`inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-3.5 text-xs font-medium transition-all duration-200 ${
                          active
                            ? "bg-[#0038A8] text-white"
                            : "border border-[rgba(10,22,40,0.10)] bg-white text-[#3B4C66] hover:border-[#0038A8]/30 hover:text-[#0A1628]"
                        }`}
                      >
                        <span>{tab.label}</span>
                        <span
                          className={`font-mono text-[10px] tabular-nums ${
                            active ? "text-[#D6E4FF]" : "text-[#3B4C66]/80"
                          }`}
                        >
                          ({count})
                        </span>
                      </button>
                    );
                  })}
                </div>

                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-8 shrink-0 items-center gap-1.5 self-start rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] hover:border-[#0038A8] hover:text-[#0038A8] sm:self-auto"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset
                  </button>
                )}
              </div>

              <div className="flex flex-col justify-between gap-3 border-t border-[rgba(10,22,40,0.08)] pt-3 lg:flex-row lg:items-center">
                <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center lg:w-auto">
                  <div className="relative w-full sm:w-60">
                    <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#3B4C66]" />
                    <input
                      type="text"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Search indicator, source, asset..."
                      aria-label="Search threat intelligence leads"
                      className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white pl-9 pr-4 text-xs text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9"
                    />
                  </div>

                  <select
                    value={statusFilter}
                    onChange={(e) => setStatusFilter(e.target.value)}
                    aria-label="Filter leads by verification status"
                    className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9 sm:w-auto"
                  >
                    <option value="All">Status: All</option>
                    <option value="UNCORROBORATED_LEAD">Uncorroborated Leads</option>
                    <option value="ANALYST_CONFIRMED">Analyst Confirmed</option>
                    <option value="DISMISSED">Dismissed</option>
                  </select>

                  <select
                    value={sevFilter}
                    onChange={(e) => setSevFilter(e.target.value)}
                    aria-label="Filter leads by severity"
                    className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9 sm:w-auto"
                  >
                    <option value="All">Severity: All</option>
                    <option value="CRITICAL">Critical</option>
                    <option value="HIGH">High</option>
                    <option value="MEDIUM">Medium</option>
                    <option value="LOW">Low</option>
                  </select>
                </div>

                <p className="text-xs text-[#3B4C66]">
                  Confirming a lead transparently elevates{" "}
                  <strong className="text-[#0038A8]">B-RISC</strong> prioritization.
                </p>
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
                  onClick={() => void fetchLeads()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm hover:bg-[#FF4D2E] hover:text-white"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
              </div>
            )}

            {/* Hairline Expandable Threat Intel Rows */}
            {loading ? (
              <div className="mt-8 space-y-3">
                {[1, 2, 3, 4].map((k) => (
                  <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
                ))}
              </div>
            ) : filteredItems.length === 0 ? (
              <div className="py-14 text-center">
                <p className="font-mono text-xs text-[#3B4C66]">
                  No threat intelligence leads match the active filters.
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
                {filteredItems.map((lead) => {
                  const isOpen = expandedId === lead.id;
                  const isCritical = lead.severity.toUpperCase() === "CRITICAL";
                  const isHigh = isCritical || lead.severity.toUpperCase() === "HIGH";
                  const isConfirmed = lead.verification_status === "ANALYST_CONFIRMED";
                  const isDismissed = lead.verification_status === "DISMISSED";
                  const isBusy = updatingId === lead.id;

                  return (
                    <div
                      key={lead.id}
                      className={`ui-row-interactive rounded-xl px-1 py-4 sm:-mx-4 sm:px-4 ${
                        isDismissed ? "opacity-65" : ""
                      }`}
                    >
                      <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedId(isOpen ? null : lead.id)}
                          className="flex min-w-0 flex-1 items-start gap-3 text-left"
                        >
                          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors duration-200 hover:border-[#0038A8]">
                            {isOpen ? (
                              <Minus className="h-3.5 w-3.5" />
                            ) : (
                              <Plus className="h-3.5 w-3.5" />
                            )}
                          </span>

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                className={`inline-flex h-6 items-center rounded-full px-2.5 font-mono text-[10px] font-semibold uppercase ${
                                  isCritical
                                    ? "bg-[#FF4D2E] text-white"
                                    : isHigh
                                      ? "bg-[#FFF1EE] text-[#D9381E]"
                                      : "bg-[#0038A8]/10 text-[#0038A8]"
                                }`}
                              >
                                {lead.severity}
                              </span>

                              {isConfirmed ? (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-emerald-50 px-2.5 font-mono text-[10px] font-semibold uppercase text-emerald-800 ring-1 ring-emerald-300">
                                  <CheckCircle2 className="h-3 w-3" />
                                  CONFIRMED
                                </span>
                              ) : isDismissed ? (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-[#F1F5F9] px-2.5 font-mono text-[10px] font-semibold uppercase text-[#3B4C66]">
                                  <XCircle className="h-3 w-3" />
                                  DISMISSED
                                </span>
                              ) : (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2.5 font-mono text-[10px] font-semibold uppercase text-amber-900">
                                  <ShieldAlert className="h-3 w-3 text-amber-700" />
                                  UNCORROBORATED LEAD
                                </span>
                              )}

                              <span className="inline-flex h-6 items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-white px-2.5 font-mono text-[10px] font-medium text-[#0038A8]">
                                {CATEGORY_LABELS[lead.category] || lead.category}
                              </span>

                              {lead.asset_hostname && (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-[#F7F9FC] px-2.5 font-mono text-[10px] text-[#0A1628]">
                                  <Globe className="h-3 w-3 text-[#0038A8]" />
                                  {lead.asset_hostname}
                                </span>
                              )}

                              {lead.vendor_name && (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-[#F7F9FC] px-2.5 font-mono text-[10px] text-[#0A1628]">
                                  <Link2 className="h-3 w-3 text-[#FF4D2E]" />
                                  {lead.vendor_name}
                                </span>
                              )}
                            </div>

                            <p className="mt-1.5 font-display text-[15px] font-semibold text-[#0A1628]">
                              {lead.title}
                            </p>

                            <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-[#3B4C66]">
                              <span>
                                Source: <strong className="font-medium text-[#0A1628]">{lead.source_name}</strong> ({lead.source_reliability})
                              </span>
                              <span className="inline-flex items-center gap-1">
                                <Clock className="h-3 w-3" />
                                {formatDateTime(lead.observed_at)}
                              </span>
                              <span className="break-all sm:break-words">Indicator: {lead.indicator_value}</span>
                            </div>
                          </div>
                        </button>

                        {/* Right Controls: Confidence + Confirm / Dismiss + Evidence */}
                        <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-[rgba(10,22,40,0.06)] pt-2.5 xl:justify-end xl:border-t-0 xl:pt-0">
                          <div className="mr-1 font-mono text-xs tabular-nums xl:text-right">
                            <span className="text-[10px] uppercase text-[#3B4C66]">CONF </span>
                            <strong className="text-[#0038A8]">
                              {formatPercent(lead.confidence_score, { isRatio: true, decimals: 0 })}
                            </strong>
                          </div>

                          <div className="flex flex-wrap items-center gap-2">
                            {!isConfirmed && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleStatusChange(lead, "ANALYST_CONFIRMED")}
                                className="inline-flex min-h-[40px] items-center gap-1.5 whitespace-nowrap rounded-full bg-[#0038A8] px-3.5 text-xs font-semibold text-white transition-all duration-200 hover:bg-[#002884] disabled:opacity-50 xl:h-9 xl:min-h-0"
                              >
                                <CheckCircle2 className="h-3.5 w-3.5" />
                                Confirm Lead
                              </button>
                            )}

                            {!isDismissed && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleStatusChange(lead, "DISMISSED")}
                                className="inline-flex min-h-[40px] items-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#3B4C66] transition-all duration-200 hover:border-[#FF4D2E] hover:text-[#D9381E] disabled:opacity-50 xl:h-9 xl:min-h-0"
                              >
                                <XCircle className="h-3.5 w-3.5" />
                                Dismiss
                              </button>
                            )}

                            {(isConfirmed || isDismissed) && (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleStatusChange(lead, "UNCORROBORATED_LEAD")}
                                className="inline-flex min-h-[40px] items-center gap-1 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#3B4C66] hover:border-[#0038A8] hover:text-[#0038A8] disabled:opacity-50 xl:h-9 xl:min-h-0"
                              >
                                <RotateCcw className="h-3 w-3" />
                                Reset
                              </button>
                            )}

                            <button
                              type="button"
                              onClick={() =>
                                openEvidence({
                                  title: lead.title,
                                subtitle: `${CATEGORY_LABELS[lead.category] || lead.category} · ${lead.indicator_value}`,
                                badge:
                                  lead.verification_status === "ANALYST_CONFIRMED"
                                    ? "ANALYST CONFIRMED"
                                    : lead.verification_status === "DISMISSED"
                                      ? "DISMISSED"
                                      : "UNCORROBORATED LEAD",
                                badgeTone:
                                  isCritical || isConfirmed ? "coral" : "cobalt",
                                findingType: "THREAT_LEAD",
                                findingId: lead.id,
                                summary: lead.safe_excerpt,
                                severity: lead.severity,
                                priority: `${CATEGORY_LABELS[lead.category] || lead.category} · Reliability: ${lead.source_reliability}`,
                                confidence: lead.confidence_score,
                                evidenceSource: `${lead.source_name} (Reliability: ${lead.source_reliability})`,
                                provenanceKind: isConfirmed
                                  ? "manual_supplied"
                                  : "deterministic_rule",
                                provenanceNote: isConfirmed
                                  ? `Corroborated by SOC analyst${lead.analyst_rationale ? `: ${lead.analyst_rationale}` : "."}`
                                  : "Lawful external intelligence lead correlated deterministically; credentials/PII strictly redacted and treated as uncorroborated until analyst review.",
                                observations: [
                                  {
                                    label: "Matched Indicator",
                                    detail: lead.indicator_value,
                                    source: lead.category,
                                  },
                                  {
                                    label: "Linked Bank Asset",
                                    detail: lead.asset_hostname || NOT_AVAILABLE,
                                  },
                                  ...(lead.vendor_name
                                    ? [
                                        {
                                          label: "Linked Supply-Chain Vendor",
                                          detail: `${lead.vendor_name}${lead.vendor_domain ? ` (${lead.vendor_domain})` : ""}`,
                                        },
                                      ]
                                    : []),
                                  ...(lead.analyst_rationale
                                    ? [
                                        {
                                          label: "Analyst Review Rationale",
                                          detail: lead.analyst_rationale,
                                          source: lead.reviewed_at
                                            ? formatDateTime(lead.reviewed_at)
                                            : undefined,
                                        },
                                      ]
                                    : []),
                                ],
                                codeSnippet: lead.safe_excerpt,
                                codeMeta: `Redacted Safe Excerpt · ${lead.source_name}`,
                                classificationExplanation: `Ingested from lawful source '${lead.source_name}' (${lead.source_reliability} reliability) and linked to organizational exposure. Raw credentials, OTPs, and unmasked PII are strictly excluded.`,
                                remediation: lead.recommended_action,
                                lastUpdated: lead.reviewed_at || lead.observed_at,
                                humanReviewStatus:
                                  lead.verification_status === "ANALYST_CONFIRMED"
                                    ? `Analyst Confirmed (${formatDateTime(lead.reviewed_at)})`
                                    : lead.verification_status === "DISMISSED"
                                      ? `Dismissed by Analyst (${formatDateTime(lead.reviewed_at)})`
                                      : "Uncorroborated Lead — Pending Manual Analyst Verification",
                                json: {
                                  indicator_value: lead.indicator_value,
                                  verification_status: lead.verification_status,
                                  source_name: lead.source_name,
                                  source_reliability: lead.source_reliability,
                                  observed_at: lead.observed_at,
                                  safe_excerpt: lead.safe_excerpt,
                                  asset_hostname: lead.asset_hostname,
                                  vendor_name: lead.vendor_name,
                                  evidence: lead.evidence_json,
                                },
                              })
                            }
                              className="inline-flex min-h-[40px] items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-4 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] xl:h-9 xl:min-h-0 xl:px-3.5"
                            >
                              Evidence
                            </button>
                          </div>
                        </div>
                      </div>

                      {isOpen && (
                        <div className="mt-4 grid grid-cols-1 gap-4 pl-0 sm:pl-11 lg:grid-cols-3">
                          <div className="rounded-xl border border-[rgba(10,22,40,0.10)] bg-[#031338] p-4 text-white lg:col-span-2">
                            <div className="mb-2 flex items-center justify-between gap-2 font-mono text-[10px] uppercase tracking-wider text-[#B8CCF0]">
                              <span className="inline-flex items-center gap-1.5">
                                <ShieldCheck className="h-3.5 w-3.5 text-[#FF4D2E]" />
                                REDACTED SAFE EXCERPT (ZERO RAW CREDENTIALS)
                              </span>
                              <span>{lead.source_reliability} RELIABILITY</span>
                            </div>
                            <p className="break-words font-mono text-xs leading-relaxed text-[#E2ECFF]">
                              {lead.safe_excerpt}
                            </p>
                            {lead.analyst_rationale && (
                              <p className="mt-3 border-t border-white/15 pt-2.5 text-xs text-[#D6E4FF]">
                                <strong className="font-mono text-[10px] uppercase text-white">
                                  Analyst Note:{" "}
                                </strong>
                                {lead.analyst_rationale}
                              </p>
                            )}
                          </div>

                          <div className="rounded-xl border border-[#0038A8]/20 bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              Recommended Defensive Action
                            </p>
                            <p className="mt-2 text-xs leading-relaxed text-[#0A1628]">
                              {lead.recommended_action}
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
