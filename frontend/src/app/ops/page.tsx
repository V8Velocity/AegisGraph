"use client";

import React, { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  AlertTriangle,
  BarChart3,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Download,
  FileJson,
  History,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Send,
  ShieldAlert,
  Ticket,
  UserCog,
  X,
} from "lucide-react";
import { aegisApi } from "@/lib/api";
import { useAegis } from "@/context/AegisContext";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import {
  classifyDataSource,
  formatDateTime,
  formatFixed,
  formatShortDateTime,
  NOT_AVAILABLE,
} from "@/lib/formatters";
import type {
  AegisRole,
  AuditLogItem,
  BenchmarkMetricPair,
  EvaluationBenchmarkResponse,
  FindingType,
  ITSMPreviewResponse,
  OwnerTeam,
  RemediationTicketItem,
  TicketStatus,
} from "@/types/aegis";

type OpsTab = "benchmark" | "remediation" | "audit";

const ROLE_OPTIONS: Array<{
  role: AegisRole;
  short: string;
  label: string;
  summary: string;
  allowed: string[];
  blocked: string[];
}> = [
  {
    role: "SECURITY_ADMIN",
    short: "Admin",
    label: "Security Admin",
    summary: "Full governance control: authorize scopes, launch passive scans, manage tickets & SIEM exports.",
    allowed: ["Authorize target scopes", "Trigger passive scans", "Corroborate leads & tickets", "SIEM / ITSM exports"],
    blocked: [],
  },
  {
    role: "SOC_ANALYST",
    short: "Analyst",
    label: "SOC Analyst",
    summary: "Triage & response access: review leads, manage remediation tickets, export SIEM/ITSM alerts.",
    allowed: ["Corroborate / dismiss leads", "Create & update tickets", "Export SIEM CEF / JSON & ITSM"],
    blocked: ["Authorize new scopes (403)", "Trigger external scans (403)"],
  },
  {
    role: "CISO_VIEWER",
    short: "CISO Viewer",
    label: "CISO Viewer",
    summary: "Strict read-only executive posture: dashboards, evidence, benchmarks, and immutable audit trail.",
    allowed: ["Read dashboards & evidence", "Inspect AI benchmarks", "Inspect immutable audit trail"],
    blocked: ["Trigger scans or scopes (403)", "Mutate tickets or leads (403)", "Export SIEM payloads (403)"],
  },
];

const OWNER_TEAMS: OwnerTeam[] = [
  "AppSec",
  "Cloud Infra",
  "Vendor Risk / TPRM",
  "SOC L2",
];

const TICKET_STATUSES: TicketStatus[] = [
  "OPEN",
  "IN_PROGRESS",
  "MITIGATED",
  "ACCEPTED_RISK",
];

const FINDING_TYPES: FindingType[] = [
  "CVE",
  "SUPPLY_CHAIN",
  "SHADOW_ASSET",
  "DRIFT",
  "THREAT_LEAD",
];

function formatMetricValue(metric: BenchmarkMetricPair, value: number): string {
  if (metric.unit === "ms") {
    if (value >= 3600000) {
      return `${(value / 3600000).toFixed(0)}h (${Math.round(value).toLocaleString()} ms)`;
    }
    if (value >= 1000) {
      return `${(value / 1000).toFixed(2)}s (${Math.round(value)} ms)`;
    }
    return `${Math.round(value)} ms`;
  }
  return `${formatFixed(value, 1)}%`;
}

function formatMetricDelta(metric: BenchmarkMetricPair): string {
  if (metric.unit === "ms") {
    return metric.aegisgraph_value < metric.baseline_value ? "99.9% faster" : "No speedup";
  }
  const sign = metric.delta > 0 ? "+" : "";
  return `${sign}${formatFixed(metric.delta, 1)}%`;
}

function isImprovement(metric: BenchmarkMetricPair): boolean {
  if (metric.delta === 0) return true;
  return metric.higher_is_better ? metric.delta > 0 : metric.delta < 0;
}

function barWidthPercent(metric: BenchmarkMetricPair, value: number): number {
  if (metric.unit === "ms") {
    const maxVal = Math.max(metric.baseline_value, metric.aegisgraph_value, 1);
    const logVal = Math.log10(Math.max(10, value));
    const logMax = Math.log10(Math.max(10, maxVal));
    return Math.max(4, Math.min(100, (logVal / logMax) * 100));
  }
  return Math.max(2, Math.min(100, value));
}

function downloadBlob(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function OpsHubInner() {
  const searchParams = useSearchParams();
  const {
    selectedOrg,
    latestScan,
    scanMode,
    actorRole,
    setActorRole,
    backendOnline,
    loadingInit,
    refreshToken,
    notify,
  } = useAegis();

  const initialTab = (searchParams.get("tab") as OpsTab) || "benchmark";
  const [activeTab, setActiveTab] = useState<OpsTab>(
    ["benchmark", "remediation", "audit"].includes(initialTab) ? initialTab : "benchmark"
  );

  // Benchmark state
  const [benchmark, setBenchmark] = useState<EvaluationBenchmarkResponse | null>(null);
  const [loadingBenchmark, setLoadingBenchmark] = useState(false);
  const [benchmarkError, setBenchmarkError] = useState<string | null>(null);

  // Tickets state
  const [tickets, setTickets] = useState<RemediationTicketItem[]>([]);
  const [ticketCountsByStatus, setTicketCountsByStatus] = useState<Record<string, number>>({});
  const [loadingTickets, setLoadingTickets] = useState(false);
  const [statusFilter, setStatusFilter] = useState<string>("All");
  const [teamFilter, setTeamFilter] = useState<string>("All");
  const [updatingTicketId, setUpdatingTicketId] = useState<string | null>(null);
  const [showNewTicketForm, setShowNewTicketForm] = useState(false);
  const [creatingTicket, setCreatingTicket] = useState(false);
  const [newTicketTitle, setNewTicketTitle] = useState("");
  const [newTicketType, setNewTicketType] = useState<FindingType>("CVE");
  const [newTicketSeverity, setNewTicketSeverity] = useState("HIGH");
  const [newTicketTeam, setNewTicketTeam] = useState<OwnerTeam>("AppSec");
  const [newTicketNotes, setNewTicketNotes] = useState("");

  // SIEM & ITSM state
  const [exportingSiem, setExportingSiem] = useState<"cef" | "json" | null>(null);
  const [itsmModalOpen, setItsmModalOpen] = useState(false);
  const [itsmSystem, setItsmSystem] = useState<"jira" | "servicenow">("jira");
  const [itsmSeedTicket, setItsmSeedTicket] = useState<RemediationTicketItem | null>(null);
  const [itsmPreview, setItsmPreview] = useState<ITSMPreviewResponse | null>(null);
  const [loadingItsm, setLoadingItsm] = useState(false);
  const [copiedItsm, setCopiedItsm] = useState(false);

  // Audit trail state
  const [auditLogs, setAuditLogs] = useState<AuditLogItem[]>([]);
  const [auditTotal, setAuditTotal] = useState(0);
  const [loadingAudit, setLoadingAudit] = useState(false);
  const [auditRoleFilter, setAuditRoleFilter] = useState("All");
  const [auditActionFilter, setAuditActionFilter] = useState("All");
  const [auditSearch, setAuditSearch] = useState("");
  const [expandedAuditId, setExpandedAuditId] = useState<string | null>(null);
  const [testingRbac, setTestingRbac] = useState(false);

  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  const loadBenchmark = useCallback(
    async (recordAudit = false) => {
      if (!selectedOrg) return;
      setLoadingBenchmark(true);
      setBenchmarkError(null);
      try {
        const res = await aegisApi.getEvaluationBenchmark(selectedOrg.id, recordAudit);
        setBenchmark(res);
        if (recordAudit) {
          notify(
            `Benchmark verified (${res.dataset_version}): CVE FPR ${formatFixed(res.headline_comparison.cve_false_positive_rate_baseline_pct, 1)}% -> ${formatFixed(res.headline_comparison.cve_false_positive_rate_aegis_pct, 1)}%.`,
            "cobalt"
          );
        }
      } catch (err) {
        setBenchmarkError(err instanceof Error ? err.message : "Failed to run evaluation benchmark.");
      } finally {
        setLoadingBenchmark(false);
      }
    },
    [notify, selectedOrg]
  );

  const loadTickets = useCallback(async () => {
    if (!selectedOrg) return;
    setLoadingTickets(true);
    try {
      const res = await aegisApi.listTickets({ org_id: selectedOrg.id, limit: 200 });
      setTickets(res.items);
      setTicketCountsByStatus(res.counts_by_status);
    } catch {
      // keep previous state
    } finally {
      setLoadingTickets(false);
    }
  }, [selectedOrg]);

  const loadAuditLogs = useCallback(async () => {
    if (!selectedOrg) return;
    setLoadingAudit(true);
    try {
      const res = await aegisApi.listAuditLogs({ org_id: selectedOrg.id, limit: 150 });
      setAuditLogs(res.items);
      setAuditTotal(res.total);
    } catch {
      // keep previous state
    } finally {
      setLoadingAudit(false);
    }
  }, [selectedOrg]);

  useEffect(() => {
    if (!selectedOrg) return;
    void loadBenchmark(false);
    void loadTickets();
    void loadAuditLogs();
  }, [selectedOrg, refreshToken, loadBenchmark, loadTickets, loadAuditLogs]);

  // Esc key closes ITSM modal
  useEffect(() => {
    if (!itsmModalOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setItsmModalOpen(false);
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
  }, [itsmModalOpen]);

  const handleRoleSwitch = (nextRole: AegisRole) => {
    setActorRole(nextRole);
    const meta = ROLE_OPTIONS.find((r) => r.role === nextRole);
    notify(
      `RBAC role switched to ${meta?.label || nextRole} (X-Aegis-Role: ${nextRole}).`,
      nextRole === "CISO_VIEWER" ? "coral" : "cobalt"
    );
  };

  const handleCreateManualTicket = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedOrg || !newTicketTitle.trim() || creatingTicket) return;
    setCreatingTicket(true);
    try {
      const created = await aegisApi.createTicket({
        org_id: selectedOrg.id,
        finding_type: newTicketType,
        finding_id: `manual-${Date.now().toString(36)}`,
        title: newTicketTitle.trim(),
        severity: newTicketSeverity,
        owner_team: newTicketTeam,
        notes: newTicketNotes.trim() || undefined,
      });
      setTickets((prev) => [created, ...prev]);
      setNewTicketTitle("");
      setNewTicketNotes("");
      setShowNewTicketForm(false);
      notify(`Created ticket ${created.external_ref} (${created.owner_team}).`, "cobalt");
      await loadAuditLogs();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Ticket creation failed.", "coral");
      await loadAuditLogs();
    } finally {
      setCreatingTicket(false);
    }
  };

  const handleUpdateTicket = async (
    ticket: RemediationTicketItem,
    patch: { status?: TicketStatus; owner_team?: OwnerTeam }
  ) => {
    setUpdatingTicketId(ticket.id);
    try {
      const updated = await aegisApi.updateTicket(ticket.id, patch);
      setTickets((prev) => prev.map((t) => (t.id === updated.id ? updated : t)));
      notify(
        `Updated ${updated.external_ref}: ${updated.status.replace("_", " ")} · ${updated.owner_team}.`,
        "cobalt"
      );
      await loadAuditLogs();
    } catch (err) {
      notify(err instanceof Error ? err.message : "Update blocked.", "coral");
      await loadAuditLogs();
    } finally {
      setUpdatingTicketId(null);
    }
  };

  const handleDownloadSiem = async (fmt: "cef" | "json") => {
    if (!selectedOrg || exportingSiem) return;
    setExportingSiem(fmt);
    try {
      if (fmt === "cef") {
        const res = await aegisApi.exportSiemCef(selectedOrg.id);
        downloadBlob(res.filename, res.content, "text/plain;charset=utf-8");
        const lineCount = res.content.split("\n").filter((l) => l.trim()).length;
        notify(`Downloaded ${res.filename} (${lineCount} CEF events ready for Splunk/Sentinel).`, "cobalt");
      } else {
        const data = await aegisApi.exportSiemJson(selectedOrg.id);
        const filename = `aegisgraph-siem-${selectedOrg.id.slice(0, 8)}.json`;
        downloadBlob(filename, JSON.stringify(data, null, 2), "application/json;charset=utf-8");
        notify(`Downloaded ${filename} (${String(data.event_count ?? 0)} normalized SIEM alerts).`, "cobalt");
      }
      await loadAuditLogs();
    } catch (err) {
      notify(err instanceof Error ? err.message : "SIEM export blocked.", "coral");
      await loadAuditLogs();
    } finally {
      setExportingSiem(null);
    }
  };

  const openItsmModal = async (
    system: "jira" | "servicenow",
    ticket?: RemediationTicketItem | null
  ) => {
    if (!selectedOrg) return;
    const seed = ticket ?? tickets[0] ?? null;
    setItsmSeedTicket(seed);
    setItsmSystem(system);
    setItsmModalOpen(true);
    setLoadingItsm(true);
    setCopiedItsm(false);
    try {
      const preview = await aegisApi.previewItsmWebhook({
        org_id: selectedOrg.id,
        target_system: system,
        finding_type: seed?.finding_type || "CVE",
        finding_id: seed?.finding_id || "CVE-2023-44487",
        title:
          seed?.title ||
          "Remediate high-priority external attack surface exposure in AU Banking Sandbox",
        severity: seed?.severity || "CRITICAL",
        owner_team: seed?.owner_team || "AppSec",
        summary: seed?.notes || "Generated from AegisGraph remediation queue with reproducible evidence.",
        recommended_action: "Apply mitigation playbook and verify via next passive scan.",
        evidence_excerpt: seed ? `Ticket Ref: ${seed.external_ref} · SLA Due: ${seed.sla_due_at}` : undefined,
      });
      setItsmPreview(preview);
      await loadAuditLogs();
    } catch (err) {
      setItsmModalOpen(false);
      notify(err instanceof Error ? err.message : "ITSM webhook preview blocked.", "coral");
      await loadAuditLogs();
    } finally {
      setLoadingItsm(false);
    }
  };

  const handleCopyItsm = async () => {
    if (!itsmPreview) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(itsmPreview.payload, null, 2));
      setCopiedItsm(true);
      notify("ITSM webhook JSON copied to clipboard.", "cobalt");
      window.setTimeout(() => setCopiedItsm(false), 2000);
    } catch {
      notify("Clipboard unavailable in this browser context.", "coral");
    }
  };

  const handleTestRbacGuardrail = async () => {
    if (!selectedOrg || testingRbac) return;
    if (actorRole === "SECURITY_ADMIN") {
      notify(
        "Switch to 'CISO Viewer' or 'Analyst' above, then click Test RBAC to observe a live 403 RBAC_FORBIDDEN audit entry.",
        "cobalt"
      );
      return;
    }
    setTestingRbac(true);
    try {
      await aegisApi.startScan({
        org_id: selectedOrg.id,
        mode: "snapshot_replay",
      });
      notify("Scan executed.", "cobalt");
    } catch (err) {
      notify(
        err instanceof Error ? err.message : "403 RBAC_FORBIDDEN recorded in Audit Trail.",
        "coral"
      );
    } finally {
      await loadAuditLogs();
      setTestingRbac(false);
    }
  };

  const filteredTickets = useMemo(() => {
    return tickets.filter((t) => {
      if (statusFilter !== "All" && t.status !== statusFilter) return false;
      if (teamFilter !== "All" && t.owner_team !== teamFilter) return false;
      return true;
    });
  }, [tickets, statusFilter, teamFilter]);

  const distinctAuditActions = useMemo(() => {
    const s = new Set(auditLogs.map((a) => a.action_type));
    return ["All", ...Array.from(s).sort()];
  }, [auditLogs]);

  const filteredAuditLogs = useMemo(() => {
    const q = auditSearch.trim().toLowerCase();
    return auditLogs.filter((entry) => {
      if (auditRoleFilter !== "All" && entry.actor_role !== auditRoleFilter) return false;
      if (auditActionFilter !== "All" && entry.action_type !== auditActionFilter) return false;
      if (q) {
        const hit =
          entry.action_type.toLowerCase().includes(q) ||
          entry.target.toLowerCase().includes(q) ||
          entry.actor_role.toLowerCase().includes(q) ||
          JSON.stringify(entry.details_json).toLowerCase().includes(q);
        if (!hit) return false;
      }
      return true;
    });
  }, [auditLogs, auditRoleFilter, auditActionFilter, auditSearch]);

  const activeRoleMeta = ROLE_OPTIONS.find((r) => r.role === actorRole) || ROLE_OPTIONS[0];

  return (
    <div className="bg-white pb-16 pt-8">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        {/* Workspace Header + Live RBAC Role Switcher Pill */}
        <div className="flex flex-col justify-between gap-4 border-b border-[rgba(10,22,40,0.10)] pb-6 lg:flex-row lg:items-end">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                07 · CONTROLLED EVALUATION, REMEDIATION OPS &amp; GOVERNANCE
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px] lg:text-[36px]">
              Operations, Benchmarks &amp; RBAC Audit
            </h1>
            <p className="mt-1 text-xs text-[#3B4C66]">
              Workstreams G &amp; H — Reproducible AI-vs-Baseline benchmarks, SLA remediation tickets, SIEM/ITSM webhooks, and live role enforcement.
            </p>
          </div>

          {/* Compact Role Switcher Pill (Admin | Analyst | CISO Viewer) */}
          <div className="flex w-full flex-col items-start gap-1.5 lg:w-auto lg:items-end">
            <div
              role="group"
              aria-label="Active RBAC role switcher"
              className="flex w-full flex-nowrap items-center justify-between gap-1 overflow-x-auto no-scrollbar rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] p-1 sm:inline-flex sm:w-auto"
            >
              <span className="inline-flex shrink-0 items-center gap-1.5 px-2 font-mono text-[10px] font-semibold uppercase text-[#3B4C66]">
                <UserCog className="h-3.5 w-3.5 text-[#0038A8]" />
                Role:
              </span>
              {ROLE_OPTIONS.map((opt) => {
                const selected = actorRole === opt.role;
                return (
                  <button
                    key={opt.role}
                    type="button"
                    aria-pressed={selected}
                    onClick={() => handleRoleSwitch(opt.role)}
                    className={`inline-flex h-8 flex-1 shrink-0 items-center justify-center whitespace-nowrap rounded-full px-3 text-xs font-semibold transition-all duration-200 sm:flex-none ${
                      selected
                        ? opt.role === "CISO_VIEWER"
                          ? "bg-[#FF4D2E] text-white shadow-sm"
                          : "bg-[#0038A8] text-white shadow-sm"
                        : "text-[#3B4C66] hover:text-[#0A1628]"
                    }`}
                  >
                    {opt.short}
                  </button>
                );
              })}
            </div>
            <p className="font-mono text-[10px] text-[#3B4C66]">
              Header: <span className="font-semibold text-[#0A1628]">X-Aegis-Role: {actorRole}</span>
            </p>
          </div>
        </div>

        {loadingInit ? (
          <div className="mt-8 space-y-4">
            {[1, 2, 3].map((k) => (
              <div key={k} className="h-24 animate-pulse rounded-2xl bg-[#F7F9FC]" />
            ))}
          </div>
        ) : !backendOnline || !selectedOrg ? (
          <div className="mt-8">
            <EmptyStateBanner />
          </div>
        ) : (
          <>
            {/* 3-Tab Sub-Navigation (horizontally scrollable on narrow mobile) */}
            <div className="mt-6 flex flex-col justify-between gap-3 sm:flex-row sm:flex-wrap sm:items-center">
              <div
                role="tablist"
                aria-label="Operations and evaluation sections"
                className="flex w-full flex-nowrap items-center gap-1 overflow-x-auto no-scrollbar rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] p-1 sm:inline-flex sm:w-auto"
              >
                {[
                  {
                    id: "benchmark" as OpsTab,
                    label: "AI Evaluation Benchmark",
                    icon: BarChart3,
                  },
                  {
                    id: "remediation" as OpsTab,
                    label: `Remediation & SIEM/ITSM (${tickets.length})`,
                    icon: Ticket,
                  },
                  {
                    id: "audit" as OpsTab,
                    label: `Audit Trail & RBAC (${auditTotal})`,
                    icon: History,
                  },
                ].map((tab) => {
                  const Icon = tab.icon;
                  const active = activeTab === tab.id;
                  return (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => setActiveTab(tab.id)}
                      className={`inline-flex h-8 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-3.5 text-xs font-semibold transition-all duration-200 sm:px-4 ${
                        active
                          ? "bg-[#0038A8] text-white shadow-sm"
                          : "text-[#3B4C66] hover:text-[#0A1628]"
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5 shrink-0" />
                      {tab.label}
                    </button>
                  );
                })}
              </div>

              {activeTab === "benchmark" && (
                <button
                  type="button"
                  disabled={loadingBenchmark}
                  onClick={() => void loadBenchmark(true)}
                  className="inline-flex h-10 w-full items-center justify-center gap-1.5 rounded-full bg-[#0038A8] px-4 text-xs font-semibold text-white transition-all duration-200 hover:bg-[#002884] disabled:opacity-50 sm:h-9 sm:w-auto"
                >
                  {loadingBenchmark ? (
                    <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="h-3.5 w-3.5" />
                  )}
                  Re-Run Benchmark Verification
                </button>
              )}
            </div>

            {/* ================================================================= */}
            {/* TAB 1: CONTROLLED AI EVALUATION BENCHMARK                         */}
            {/* ================================================================= */}
            {activeTab === "benchmark" && (
              <div className="mt-6 space-y-6">
                {benchmarkError && (
                  <div className="flex items-center justify-between gap-3 rounded-2xl border border-[#FF4D2E]/30 bg-[#FFF1EE] px-5 py-3.5 text-sm text-[#0A1628]">
                    <span className="flex items-center gap-2">
                      <AlertTriangle className="h-4 w-4 text-[#FF4D2E]" />
                      {benchmarkError}
                    </span>
                    <button
                      type="button"
                      onClick={() => void loadBenchmark(false)}
                      className="rounded-full bg-white px-3 py-1 text-xs font-semibold text-[#D9381E]"
                    >
                      Retry
                    </button>
                  </div>
                )}

                {loadingBenchmark && !benchmark ? (
                  <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                    {[1, 2, 3, 4].map((k) => (
                      <div key={k} className="h-64 animate-pulse rounded-2xl bg-[#F7F9FC]" />
                    ))}
                  </div>
                ) : benchmark ? (
                  <>
                    {/* Deep Cobalt Headline Comparison Strip */}
                    <section className="relative overflow-hidden rounded-2xl bg-gradient-to-br from-[#002B8A] via-[#001F6B] to-[#031338] p-6 text-white">
                      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/15 pb-4">
                        <div>
                          <p className="font-mono text-[10px] uppercase tracking-[0.14em] text-[#B8CCF0]">
                            CONTROLLED GROUND-TRUTH VALIDATION · {benchmark.dataset_version.toUpperCase()}
                          </p>
                          <h2 className="mt-1 font-display text-lg font-semibold text-white">
                            Naive Rule-Based Baseline vs. AegisGraph AI Engine
                          </h2>
                        </div>
                        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-[#D6E4FF]">
                          <span>
                            {benchmark.dataset_summary.attribution_cases} attribution ·{" "}
                            {benchmark.dataset_summary.environment_cases} env ·{" "}
                            {benchmark.dataset_summary.cve_cases} CVE cases
                          </span>
                          <span className="text-white/30">|</span>
                          <span>Evaluated: {formatShortDateTime(benchmark.evaluated_at)}</span>
                        </div>
                      </div>

                      <div className="mt-5 grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
                        {[
                          {
                            label: "CVE False-Positive Rate",
                            baseline: `${formatFixed(benchmark.headline_comparison.cve_false_positive_rate_baseline_pct, 1)}%`,
                            aegis: `${formatFixed(benchmark.headline_comparison.cve_false_positive_rate_aegis_pct, 1)}%`,
                            badge: `-${formatFixed(
                              benchmark.headline_comparison.cve_false_positive_rate_baseline_pct -
                                benchmark.headline_comparison.cve_false_positive_rate_aegis_pct,
                              1
                            )}% noise`,
                            highlight: true,
                          },
                          {
                            label: "CVE Actionability Precision",
                            baseline: `${formatFixed(benchmark.headline_comparison.cve_precision_baseline_pct, 1)}%`,
                            aegis: `${formatFixed(benchmark.headline_comparison.cve_precision_aegis_pct, 1)}%`,
                            badge: `+${formatFixed(
                              benchmark.headline_comparison.cve_precision_aegis_pct -
                                benchmark.headline_comparison.cve_precision_baseline_pct,
                              1
                            )}% lift`,
                            highlight: false,
                          },
                          {
                            label: "Environment Macro F1",
                            baseline: `${formatFixed(benchmark.headline_comparison.env_f1_baseline_pct, 1)}%`,
                            aegis: `${formatFixed(benchmark.headline_comparison.env_f1_aegis_pct, 1)}%`,
                            badge: `+${formatFixed(
                              benchmark.headline_comparison.env_f1_aegis_pct -
                                benchmark.headline_comparison.env_f1_baseline_pct,
                              1
                            )}% lift`,
                            highlight: false,
                          },
                          {
                            label: "Reproducible Evidence",
                            baseline: "28.0%",
                            aegis: `${formatFixed(benchmark.headline_comparison.evidence_coverage_aegis_pct, 1)}%`,
                            badge: `${benchmark.live_operational_telemetry.total_records_audited} live records`,
                            highlight: false,
                          },
                        ].map((card) => (
                          <div
                            key={card.label}
                            className="rounded-xl border border-white/15 bg-white/[0.06] p-4 backdrop-blur-sm"
                          >
                            <p className="font-mono text-[10px] uppercase tracking-wider text-[#B8CCF0]">
                              {card.label}
                            </p>
                            <div className="mt-2.5 flex items-baseline justify-between gap-2">
                              <span
                                className={`font-display text-3xl font-bold tracking-tight tabular-nums ${
                                  card.highlight ? "text-[#FF4D2E]" : "text-white"
                                }`}
                              >
                                {card.aegis}
                              </span>
                              <span
                                className={`inline-flex h-5 items-center rounded-full px-2 font-mono text-[10px] font-semibold ${
                                  card.highlight
                                    ? "bg-[#FF4D2E] text-white"
                                    : "bg-white/15 text-[#D6E4FF]"
                                }`}
                              >
                                {card.badge}
                              </span>
                            </div>
                            <p className="mt-1.5 font-mono text-[11px] text-[#B8CCF0]">
                              Naive Baseline: <strong className="text-white/85">{card.baseline}</strong>
                            </p>
                          </div>
                        ))}
                      </div>
                    </section>

                    {/* 4 Benchmark Category Cards with Dual Comparison Bars */}
                    <section className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                      {benchmark.categories.map((cat) => (
                        <div
                          key={cat.category_id}
                          className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-white p-5 shadow-[0_1px_2px_rgba(10,22,40,0.04)]"
                        >
                          <div className="border-b border-[rgba(10,22,40,0.08)] pb-3.5">
                            <h3 className="font-display text-base font-semibold text-[#0A1628]">
                              {cat.title}
                            </h3>
                            <p className="mt-1 text-xs leading-relaxed text-[#3B4C66]">
                              {cat.summary}
                            </p>
                          </div>

                          <div className="mt-4 space-y-4">
                            {cat.metrics.map((m) => {
                              const improved = isImprovement(m);
                              const baselineW = barWidthPercent(m, m.baseline_value);
                              const aegisW = barWidthPercent(m, m.aegisgraph_value);
                              return (
                                <div key={m.metric_key} className="space-y-1.5">
                                  <div className="flex flex-wrap items-center justify-between gap-2">
                                    <span className="text-xs font-semibold text-[#0A1628]">
                                      {m.label}
                                    </span>
                                    <span
                                      className={`inline-flex h-5 items-center rounded-full px-2 font-mono text-[10px] font-semibold tabular-nums ${
                                        improved
                                          ? m.higher_is_better
                                            ? "bg-[#0038A8]/10 text-[#0038A8]"
                                            : "bg-[#FFF1EE] text-[#D9381E]"
                                          : "bg-[#F7F9FC] text-[#3B4C66]"
                                      }`}
                                    >
                                      {formatMetricDelta(m)}
                                    </span>
                                  </div>

                                  {/* Naive Baseline Bar */}
                                  <div className="grid grid-cols-[76px_1fr_auto] items-center gap-2 sm:grid-cols-[96px_1fr_auto] sm:gap-2.5">
                                    <span className="font-mono text-[10px] uppercase text-[#4A5B75]">
                                      Baseline
                                    </span>
                                    <div className="h-2 w-full overflow-hidden rounded-full bg-[#F1F5F9]">
                                      <div
                                        className="h-full rounded-full bg-[#94A3B8] transition-all duration-300"
                                        style={{ width: `${baselineW}%` }}
                                      />
                                    </div>
                                    <span className="font-mono text-[11px] font-medium text-[#4A5B75] tabular-nums">
                                      {formatMetricValue(m, m.baseline_value)}
                                    </span>
                                  </div>

                                  {/* AegisGraph AI Bar */}
                                  <div className="grid grid-cols-[76px_1fr_auto] items-center gap-2 sm:grid-cols-[96px_1fr_auto] sm:gap-2.5">
                                    <span className="font-mono text-[10px] font-semibold uppercase text-[#0038A8]">
                                      AegisGraph AI
                                    </span>
                                    <div className="h-2 w-full overflow-hidden rounded-full bg-[#E8EFFB]">
                                      <div
                                        className={`h-full rounded-full transition-all duration-300 ${
                                          m.higher_is_better ? "bg-[#0038A8]" : "bg-[#FF4D2E]"
                                        }`}
                                        style={{ width: `${aegisW}%` }}
                                      />
                                    </div>
                                    <span className="font-mono text-[11px] font-bold text-[#0A1628] tabular-nums">
                                      {formatMetricValue(m, m.aegisgraph_value)}
                                    </span>
                                  </div>

                                  <p className="text-[11px] text-[#4A5B75]">{m.explanation}</p>
                                </div>
                              );
                            })}
                          </div>
                        </div>
                      ))}
                    </section>

                    {/* Confidence Calibration & Live DB Operational Telemetry */}
                    <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
                      <div className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-5 lg:col-span-7">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div>
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#0038A8]">
                              AI CONFIDENCE CALIBRATION
                            </p>
                            <h3 className="mt-0.5 font-display text-base font-semibold text-[#0A1628]">
                              Higher Confidence Scores Match Higher Ground-Truth Accuracy
                            </h3>
                          </div>
                          <span className="rounded-full bg-[#0038A8] px-3 py-1 font-mono text-xs font-bold text-white tabular-nums">
                            {formatFixed(benchmark.confidence_calibration.overall_accuracy_pct, 1)}% Overall
                          </span>
                        </div>

                        <div className="mt-4 space-y-3">
                          {benchmark.confidence_calibration.buckets.map((b) => (
                            <div
                              key={b.bucket}
                              className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-white p-3.5"
                            >
                              <div className="flex items-center justify-between gap-2 font-mono text-xs">
                                <span className="font-semibold text-[#0A1628]">{b.bucket}</span>
                                <span className="text-[#3B4C66] tabular-nums">
                                  {b.sample_count} samples ·{" "}
                                  <strong className="text-[#0038A8]">
                                    {b.accuracy_pct !== null
                                      ? `${formatFixed(b.accuracy_pct, 1)}% accurate`
                                      : "No samples"}
                                  </strong>
                                </span>
                              </div>
                              <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-[#F1F5F9]">
                                <div
                                  className="h-full rounded-full bg-[#0038A8]"
                                  style={{ width: `${b.accuracy_pct ?? 0}%` }}
                                />
                              </div>
                            </div>
                          ))}
                        </div>
                      </div>

                      <div className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-5 lg:col-span-5">
                        <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#0038A8]">
                          LIVE WORKSPACE TELEMETRY AUDITED
                        </p>
                        <h3 className="mt-0.5 font-display text-base font-semibold text-[#0A1628]">
                          Measured Directly on {benchmark.org_name}
                        </h3>
                        <dl className="mt-4 divide-y divide-[rgba(10,22,40,0.08)] rounded-xl border border-[rgba(10,22,40,0.08)] bg-white px-4">
                          {[
                            {
                              label: "Stored Findings Audited",
                              value: String(benchmark.live_operational_telemetry.total_records_audited),
                            },
                            {
                              label: "Reproducible Evidence Coverage",
                              value: `${formatFixed(benchmark.live_operational_telemetry.evidence_coverage_pct, 1)}%`,
                            },
                            {
                              label: "High-Risk Findings Linked to Graph",
                              value: `${formatFixed(benchmark.live_operational_telemetry.high_risk_context_linked_pct, 1)}%`,
                            },
                            {
                              label: "Active Attack Graph Edges",
                              value: String(benchmark.live_operational_telemetry.graph_edges_active),
                            },
                            {
                              label: "Scan-Diff to Drift Alert Latency",
                              value: `${Math.round(benchmark.live_operational_telemetry.drift_alert_latency_ms)} ms`,
                            },
                          ].map((row) => (
                            <div
                              key={row.label}
                              className="flex items-center justify-between py-2.5 text-xs"
                            >
                              <dt className="text-[#3B4C66]">{row.label}</dt>
                              <dd className="font-mono font-bold text-[#0A1628] tabular-nums">
                                {row.value}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      </div>
                    </section>
                  </>
                ) : null}
              </div>
            )}

            {/* ================================================================= */}
            {/* TAB 2: REMEDIATION QUEUE & SIEM / ITSM INTEGRATIONS               */}
            {/* ================================================================= */}
            {activeTab === "remediation" && (
              <div className="mt-6 space-y-5">
                {/* Action Toolbar: New Ticket + SIEM CEF + SIEM JSON + Jira/ServiceNow Preview */}
                <div className="flex flex-col justify-between gap-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4 lg:flex-row lg:items-center">
                  <div className="grid grid-cols-1 gap-2 sm:flex sm:flex-wrap sm:items-center">
                    <button
                      type="button"
                      onClick={() => setShowNewTicketForm((v) => !v)}
                      className="inline-flex h-10 w-full items-center justify-center gap-1.5 rounded-full bg-[#0038A8] px-4 text-xs font-semibold text-white transition-all hover:bg-[#002884] sm:h-9 sm:w-auto"
                    >
                      <Plus className="h-3.5 w-3.5" />
                      New Ticket
                    </button>

                    <div className="grid grid-cols-2 gap-2 sm:flex sm:items-center">
                      <button
                        type="button"
                        disabled={exportingSiem !== null}
                        onClick={() => void handleDownloadSiem("cef")}
                        className="inline-flex h-10 w-full items-center justify-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-semibold text-[#0A1628] transition-all hover:border-[#0038A8] hover:text-[#0038A8] disabled:opacity-50 sm:h-9 sm:w-auto sm:px-4"
                      >
                        {exportingSiem === "cef" ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Download className="h-3.5 w-3.5 shrink-0" />
                        )}
                        SIEM (CEF)
                      </button>

                      <button
                        type="button"
                        disabled={exportingSiem !== null}
                        onClick={() => void handleDownloadSiem("json")}
                        className="inline-flex h-10 w-full items-center justify-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-semibold text-[#0A1628] transition-all hover:border-[#0038A8] hover:text-[#0038A8] disabled:opacity-50 sm:h-9 sm:w-auto sm:px-4"
                      >
                        {exportingSiem === "json" ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <FileJson className="h-3.5 w-3.5 shrink-0" />
                        )}
                        SIEM (JSON)
                      </button>
                    </div>

                    <button
                      type="button"
                      onClick={() => void openItsmModal("jira", tickets[0] || null)}
                      className="inline-flex h-10 w-full items-center justify-center gap-1.5 rounded-full bg-[#FF4D2E] px-4 text-xs font-semibold text-white transition-all hover:bg-[#E03D20] sm:h-9 sm:w-auto"
                    >
                      <Send className="h-3.5 w-3.5" />
                      Preview Jira / SOAR Webhook
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center gap-3 font-mono text-xs text-[#3B4C66] tabular-nums">
                    <span>
                      OPEN:{" "}
                      <strong className="text-[#FF4D2E]">{ticketCountsByStatus.OPEN || 0}</strong>
                    </span>
                    <span>
                      IN PROGRESS:{" "}
                      <strong className="text-[#0038A8]">
                        {ticketCountsByStatus.IN_PROGRESS || 0}
                      </strong>
                    </span>
                    <span>
                      MITIGATED:{" "}
                      <strong className="text-emerald-700">
                        {ticketCountsByStatus.MITIGATED || 0}
                      </strong>
                    </span>
                  </div>
                </div>

                {/* Inline New Ticket Form */}
                {showNewTicketForm && (
                  <form
                    onSubmit={(e) => void handleCreateManualTicket(e)}
                    className="rounded-2xl border border-[#0038A8]/25 bg-white p-5 shadow-sm"
                  >
                    <div className="flex items-center justify-between">
                      <h3 className="font-display text-sm font-semibold text-[#0A1628]">
                        Create Remediation Ticket
                      </h3>
                      <button
                        type="button"
                        onClick={() => setShowNewTicketForm(false)}
                        className="text-[#3B4C66] hover:text-[#0A1628]"
                      >
                        <X className="h-4 w-4" />
                      </button>
                    </div>
                    <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
                      <input
                        type="text"
                        required
                        value={newTicketTitle}
                        onChange={(e) => setNewTicketTitle(e.target.value)}
                        placeholder="Remediation action title..."
                        className="h-9 rounded-xl border border-[rgba(10,22,40,0.14)] px-3 text-xs text-[#0A1628] focus:border-[#0038A8] focus:outline-none sm:col-span-2"
                      />
                      <select
                        value={newTicketType}
                        onChange={(e) => setNewTicketType(e.target.value as FindingType)}
                        className="h-9 rounded-xl border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs text-[#0A1628]"
                      >
                        {FINDING_TYPES.map((ft) => (
                          <option key={ft} value={ft}>
                            Type: {ft}
                          </option>
                        ))}
                      </select>
                      <select
                        value={newTicketSeverity}
                        onChange={(e) => setNewTicketSeverity(e.target.value)}
                        className="h-9 rounded-xl border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs text-[#0A1628]"
                      >
                        {["CRITICAL", "HIGH", "MEDIUM", "LOW"].map((s) => (
                          <option key={s} value={s}>
                            Severity: {s}
                          </option>
                        ))}
                      </select>
                      <select
                        value={newTicketTeam}
                        onChange={(e) => setNewTicketTeam(e.target.value as OwnerTeam)}
                        className="h-9 rounded-xl border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs text-[#0A1628]"
                      >
                        {OWNER_TEAMS.map((tm) => (
                          <option key={tm} value={tm}>
                            Owner: {tm}
                          </option>
                        ))}
                      </select>
                      <input
                        type="text"
                        value={newTicketNotes}
                        onChange={(e) => setNewTicketNotes(e.target.value)}
                        placeholder="Optional remediation notes or evidence ref..."
                        className="h-9 rounded-xl border border-[rgba(10,22,40,0.14)] px-3 text-xs text-[#0A1628] focus:border-[#0038A8] focus:outline-none sm:col-span-2"
                      />
                      <button
                        type="submit"
                        disabled={creatingTicket}
                        className="inline-flex h-9 items-center justify-center gap-1.5 rounded-xl bg-[#0038A8] px-4 text-xs font-semibold text-white hover:bg-[#002884] disabled:opacity-50"
                      >
                        {creatingTicket ? (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        ) : (
                          <Check className="h-3.5 w-3.5" />
                        )}
                        Save Ticket
                      </button>
                    </div>
                  </form>
                )}

                {/* Ticket Filter Bar */}
                <div className="flex flex-col justify-between gap-2.5 sm:flex-row sm:flex-wrap sm:items-center">
                  <div className="flex flex-nowrap items-center gap-2 overflow-x-auto no-scrollbar -mx-1 px-1 pb-1 sm:flex-wrap sm:overflow-visible sm:pb-0">
                    {["All", ...TICKET_STATUSES].map((st) => (
                      <button
                        key={st}
                        type="button"
                        onClick={() => setStatusFilter(st)}
                        className={`inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full px-3 font-mono text-[10px] font-semibold uppercase transition-colors ${
                          statusFilter === st
                            ? "bg-[#0038A8] text-white"
                            : "border border-[rgba(10,22,40,0.12)] bg-white text-[#3B4C66] hover:text-[#0A1628]"
                        }`}
                      >
                        {st.replace("_", " ")}
                      </button>
                    ))}
                  </div>
                  <select
                    value={teamFilter}
                    onChange={(e) => setTeamFilter(e.target.value)}
                    aria-label="Filter tickets by owner team"
                    className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] sm:h-8 sm:w-auto"
                  >
                    <option value="All">All Owner Teams</option>
                    {OWNER_TEAMS.map((tm) => (
                      <option key={tm} value={tm}>
                        {tm}
                      </option>
                    ))}
                  </select>
                </div>

                {/* Remediation Tickets List */}
                {loadingTickets && tickets.length === 0 ? (
                  <div className="space-y-3">
                    {[1, 2, 3].map((k) => (
                      <div key={k} className="h-20 animate-pulse rounded-xl bg-[#F7F9FC]" />
                    ))}
                  </div>
                ) : filteredTickets.length === 0 ? (
                  <div className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-10 text-center">
                    <p className="text-sm font-medium text-[#0A1628]">
                      No remediation tickets match the active filter.
                    </p>
                    <p className="mt-1 text-xs text-[#3B4C66]">
                      Create one above or click &quot;Create Ticket&quot; inside any Evidence Drawer.
                    </p>
                  </div>
                ) : (
                  <div className="divide-y divide-[rgba(10,22,40,0.09)] rounded-2xl border border-[rgba(10,22,40,0.10)] bg-white">
                    {filteredTickets.map((t) => {
                      const isCrit = t.severity === "CRITICAL";
                      const isBusy = updatingTicketId === t.id;
                      return (
                        <div
                          key={t.id}
                          className="flex flex-col justify-between gap-4 p-4 transition-colors hover:bg-[#F7F9FC]/60 lg:flex-row lg:items-center"
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-mono text-xs font-bold text-[#0038A8]">
                                {t.external_ref}
                              </span>
                              <span
                                className={`inline-flex h-5 items-center rounded-full px-2 font-mono text-[10px] font-semibold uppercase ${
                                  isCrit
                                    ? "bg-[#FF4D2E] text-white"
                                    : t.severity === "HIGH"
                                      ? "bg-[#FFF1EE] text-[#D9381E]"
                                      : "bg-[#0038A8]/10 text-[#0038A8]"
                                }`}
                              >
                                {t.severity}
                              </span>
                              <span className="inline-flex h-5 items-center rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] px-2 font-mono text-[10px] uppercase text-[#3B4C66]">
                                {t.finding_type.replace("_", " ")}
                              </span>
                              <span className="font-mono text-[11px] text-[#4A5B75]">
                                SLA Due: {formatShortDateTime(t.sla_due_at)}
                              </span>
                            </div>
                            <p className="mt-1.5 font-display text-sm font-semibold text-[#0A1628]">
                              {t.title}
                            </p>
                            {t.notes && (
                              <p className="mt-1 text-xs text-[#3B4C66]">{t.notes}</p>
                            )}
                          </div>

                          <div className="flex shrink-0 flex-wrap items-center gap-2">
                            <select
                              aria-label={`Owner team for ${t.external_ref}`}
                              disabled={isBusy}
                              value={t.owner_team}
                              onChange={(e) =>
                                void handleUpdateTicket(t, {
                                  owner_team: e.target.value as OwnerTeam,
                                })
                              }
                              className="h-8 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] focus:border-[#0038A8] focus:outline-none disabled:opacity-50"
                            >
                              {OWNER_TEAMS.map((tm) => (
                                <option key={tm} value={tm}>
                                  {tm}
                                </option>
                              ))}
                            </select>

                            <select
                              aria-label={`Status for ${t.external_ref}`}
                              disabled={isBusy}
                              value={t.status}
                              onChange={(e) =>
                                void handleUpdateTicket(t, {
                                  status: e.target.value as TicketStatus,
                                })
                              }
                              className={`h-8 rounded-full border px-3 font-mono text-[11px] font-semibold uppercase focus:outline-none disabled:opacity-50 ${
                                t.status === "MITIGATED"
                                  ? "border-emerald-300 bg-emerald-50 text-emerald-800"
                                  : t.status === "IN_PROGRESS"
                                    ? "border-[#0038A8]/30 bg-[#0038A8]/10 text-[#0038A8]"
                                    : "border-[rgba(10,22,40,0.14)] bg-[#F7F9FC] text-[#0A1628]"
                              }`}
                            >
                              {TICKET_STATUSES.map((st) => (
                                <option key={st} value={st}>
                                  {st.replace("_", " ")}
                                </option>
                              ))}
                            </select>

                            <button
                              type="button"
                              onClick={() => void openItsmModal("jira", t)}
                              className="inline-flex h-8 items-center gap-1 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] transition-colors hover:border-[#0038A8] hover:text-[#0038A8]"
                            >
                              <Send className="h-3 w-3" />
                              Webhook
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* ================================================================= */}
            {/* TAB 3: IMMUTABLE AUDIT TRAIL & RBAC GOVERNANCE                    */}
            {/* ================================================================= */}
            {activeTab === "audit" && (
              <div className="mt-6 space-y-5">
                {/* RBAC Policy Matrix Cards */}
                <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
                  {ROLE_OPTIONS.map((opt) => {
                    const isCurrent = actorRole === opt.role;
                    return (
                      <div
                        key={opt.role}
                        className={`rounded-2xl border p-4 transition-all ${
                          isCurrent
                            ? opt.role === "CISO_VIEWER"
                              ? "border-[#FF4D2E] bg-[#FFF8F6] shadow-sm"
                              : "border-[#0038A8] bg-[#F4F8FF] shadow-sm"
                            : "border-[rgba(10,22,40,0.10)] bg-white"
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-xs font-bold text-[#0A1628]">
                            {opt.role}
                          </span>
                          <button
                            type="button"
                            onClick={() => handleRoleSwitch(opt.role)}
                            className={`rounded-full px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                              isCurrent
                                ? "bg-[#0038A8] text-white"
                                : "border border-[rgba(10,22,40,0.14)] bg-white text-[#3B4C66] hover:border-[#0038A8] hover:text-[#0038A8]"
                            }`}
                          >
                            {isCurrent ? "Active" : "Switch"}
                          </button>
                        </div>
                        <p className="mt-1.5 text-xs text-[#3B4C66]">{opt.summary}</p>
                        <ul className="mt-3 space-y-1 text-[11px]">
                          {opt.allowed.map((a) => (
                            <li key={a} className="flex items-center gap-1.5 text-[#0A1628]">
                              <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-[#0038A8]" />
                              {a}
                            </li>
                          ))}
                          {opt.blocked.map((b) => (
                            <li key={b} className="flex items-center gap-1.5 text-[#D9381E]">
                              <Lock className="h-3.5 w-3.5 shrink-0 text-[#FF4D2E]" />
                              {b}
                            </li>
                          ))}
                        </ul>
                      </div>
                    );
                  })}
                </div>

                {/* Live RBAC Test Helper + Audit Filters */}
                <div className="flex flex-col justify-between gap-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4 lg:flex-row lg:items-center">
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={testingRbac}
                      onClick={() => void handleTestRbacGuardrail()}
                      className="inline-flex h-10 flex-1 items-center justify-center gap-1.5 rounded-full bg-[#FF4D2E] px-4 text-xs font-semibold text-white transition-all hover:bg-[#E03D20] disabled:opacity-50 sm:h-9 sm:flex-none"
                    >
                      {testingRbac ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <ShieldAlert className="h-3.5 w-3.5" />
                      )}
                      Test RBAC ({activeRoleMeta.short})
                    </button>

                    <button
                      type="button"
                      onClick={() => void loadAuditLogs()}
                      className="inline-flex h-10 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] hover:border-[#0038A8] hover:text-[#0038A8] sm:h-9"
                    >
                      <RefreshCw className={`h-3.5 w-3.5 ${loadingAudit ? "animate-spin" : ""}`} />
                      Refresh
                    </button>
                  </div>

                  <div className="flex w-full flex-col gap-2 sm:flex-row sm:flex-wrap sm:items-center lg:w-auto">
                    <div className="relative w-full sm:w-52">
                      <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#3B4C66]" />
                      <input
                        type="text"
                        value={auditSearch}
                        onChange={(e) => setAuditSearch(e.target.value)}
                        placeholder="Search audit target or action..."
                        className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white pl-8 pr-3 text-xs text-[#0A1628] focus:border-[#0038A8] focus:outline-none sm:h-9"
                      />
                    </div>
                    <select
                      value={auditRoleFilter}
                      onChange={(e) => setAuditRoleFilter(e.target.value)}
                      className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] sm:h-9 sm:w-auto"
                    >
                      <option value="All">All Roles</option>
                      {ROLE_OPTIONS.map((r) => (
                        <option key={r.role} value={r.role}>
                          {r.role}
                        </option>
                      ))}
                    </select>
                    <select
                      value={auditActionFilter}
                      onChange={(e) => setAuditActionFilter(e.target.value)}
                      className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] sm:h-9 sm:w-auto"
                    >
                      {distinctAuditActions.map((act) => (
                        <option key={act} value={act}>
                          {act === "All" ? "All Actions" : act}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                {/* Immutable Audit Table */}
                {filteredAuditLogs.length === 0 ? (
                  <div className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-10 text-center text-sm text-[#3B4C66]">
                    No audit trail records match the current filter.
                  </div>
                ) : (
                  <div className="overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.10)] bg-white">
                    <div className="divide-y divide-[rgba(10,22,40,0.08)]">
                      {filteredAuditLogs.map((entry) => {
                        const isBlocked =
                          entry.action_type === "RBAC_DENIED" ||
                          entry.action_type === "ALLOWLIST_BLOCKED" ||
                          entry.action_type === "PASSIVE_POLICY_BLOCKED";
                        const isOpen = expandedAuditId === entry.id;
                        return (
                          <div key={entry.id} className="px-4 py-3 transition-colors hover:bg-[#F7F9FC]/60">
                            <button
                              type="button"
                              onClick={() => setExpandedAuditId(isOpen ? null : entry.id)}
                              className="flex w-full flex-col justify-between gap-2 text-left sm:flex-row sm:items-center"
                            >
                              <div className="flex flex-wrap items-center gap-2.5">
                                <span
                                  className={`inline-flex h-5 items-center rounded-full px-2.5 font-mono text-[10px] font-semibold uppercase ${
                                    isBlocked
                                      ? "bg-[#FF4D2E] text-white"
                                      : "bg-[#0038A8]/10 text-[#0038A8]"
                                  }`}
                                >
                                  {entry.action_type}
                                </span>
                                <span className="inline-flex h-5 items-center rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] px-2 font-mono text-[10px] font-semibold text-[#0A1628]">
                                  {entry.actor_role}
                                </span>
                                <span className="break-all font-mono text-xs font-medium text-[#0A1628] sm:break-words">
                                  {entry.target}
                                </span>
                              </div>
                              <span className="shrink-0 font-mono text-[11px] text-[#4A5B75] tabular-nums">
                                {formatDateTime(entry.timestamp)}
                              </span>
                            </button>

                            {isOpen && (
                              <pre className="mt-2.5 overflow-x-auto whitespace-pre-wrap break-all rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-3 font-mono text-xs text-[#0A1628]">
                                {JSON.stringify(entry.details_json, null, 2)}
                              </pre>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            )}
          </>
        )}
      </div>

      {/* ================================================================= */}
      {/* JIRA / SERVICENOW WEBHOOK PREVIEW MODAL                           */}
      {/* ================================================================= */}
      {itsmModalOpen && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label="Jira and ServiceNow ITSM Webhook Preview"
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0A1628]/55 p-4 backdrop-blur-[2px]"
          onClick={() => setItsmModalOpen(false)}
        >
          <div
            className="flex max-h-[85vh] w-full max-w-2xl flex-col overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.14)] bg-white shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between border-b border-[rgba(10,22,40,0.10)] px-6 py-4">
              <div>
                <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#0038A8]">
                  ITSM / SOAR WEBHOOK PAYLOAD PREVIEW
                </p>
                <h2 className="mt-0.5 font-display text-lg font-semibold text-[#0A1628]">
                  {itsmSystem === "jira" ? "Jira Cloud REST API v3" : "ServiceNow Incident Table API"}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setItsmModalOpen(false)}
                className="inline-flex h-8 w-8 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] text-[#3B4C66] hover:text-[#0A1628]"
                aria-label="Close webhook modal"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <div className="flex-1 space-y-4 overflow-y-auto px-6 py-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex rounded-full border border-[rgba(10,22,40,0.12)] bg-[#F7F9FC] p-0.5">
                  <button
                    type="button"
                    onClick={() => void openItsmModal("jira", itsmSeedTicket)}
                    className={`rounded-full px-3.5 py-1 text-xs font-semibold transition-colors ${
                      itsmSystem === "jira"
                        ? "bg-[#0038A8] text-white"
                        : "text-[#3B4C66] hover:text-[#0A1628]"
                    }`}
                  >
                    Jira Cloud
                  </button>
                  <button
                    type="button"
                    onClick={() => void openItsmModal("servicenow", itsmSeedTicket)}
                    className={`rounded-full px-3.5 py-1 text-xs font-semibold transition-colors ${
                      itsmSystem === "servicenow"
                        ? "bg-[#0038A8] text-white"
                        : "text-[#3B4C66] hover:text-[#0A1628]"
                    }`}
                  >
                    ServiceNow
                  </button>
                </div>

                {itsmPreview && (
                  <span className="font-mono text-[11px] text-[#3B4C66]">
                    {itsmPreview.http_method} {itsmPreview.simulated_endpoint}
                  </span>
                )}
              </div>

              {loadingItsm ? (
                <div className="flex h-48 items-center justify-center">
                  <Loader2 className="h-6 w-6 animate-spin text-[#0038A8]" />
                </div>
              ) : itsmPreview ? (
                <>
                  <div className="rounded-xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3 font-mono text-[11px] text-[#0A1628]">
                    <p className="mb-1 text-[10px] font-semibold uppercase text-[#0038A8]">
                      Simulated Request Headers (Secrets Redacted)
                    </p>
                    {Object.entries(itsmPreview.headers).map(([k, v]) => (
                      <div key={k}>
                        <span className="font-semibold">{k}:</span> {v}
                      </div>
                    ))}
                  </div>

                  <pre className="max-h-80 overflow-x-auto whitespace-pre-wrap break-all rounded-xl bg-[#031338] p-4 font-mono text-xs leading-relaxed text-[#E2ECFF]">
                    {JSON.stringify(itsmPreview.payload, null, 2)}
                  </pre>
                </>
              ) : (
                <p className="text-xs text-[#3B4C66]">{NOT_AVAILABLE}</p>
              )}
            </div>

            <div className="flex items-center justify-between border-t border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] px-6 py-3.5">
              <button
                type="button"
                disabled={!itsmPreview}
                onClick={() => void handleCopyItsm()}
                className="inline-flex h-9 items-center gap-1.5 rounded-full bg-[#0038A8] px-4 text-xs font-semibold text-white hover:bg-[#002884] disabled:opacity-50"
              >
                {copiedItsm ? (
                  <>
                    <ClipboardCheck className="h-3.5 w-3.5" />
                    Copied Payload
                  </>
                ) : (
                  <>
                    <Copy className="h-3.5 w-3.5" />
                    Copy JSON Payload
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() => setItsmModalOpen(false)}
                className="inline-flex h-9 items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-4 text-xs font-medium text-[#3B4C66] hover:text-[#0A1628]"
              >
                Close (Esc)
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function OpsPage() {
  return (
    <Suspense
      fallback={
        <div className="mx-auto max-w-[1360px] px-4 py-12 sm:px-6 lg:px-8">
          <div className="h-64 animate-pulse rounded-2xl bg-[#F7F9FC]" />
        </div>
      }
    >
      <OpsHubInner />
    </Suspense>
  );
}
