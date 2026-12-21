"use client";

import React, { Suspense, useCallback, useEffect, useMemo, useState } from "react";
import { useSearchParams } from "next/navigation";
import {
  Flame,
  RotateCcw,
  ShieldAlert,
  CheckCircle2,
  FileJson,
  Loader2,
  GitFork,
  Layers,
  Crosshair,
  ChevronDown,
  ChevronUp,
  PanelRightClose,
  PanelRightOpen,
  Maximize2,
  ArrowRight,
  Link2,
  AlertTriangle,
  RefreshCw,
} from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import { classifyDataSource, formatFixed, formatPercent } from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { AttackGraphCanvas, type GraphViewMode } from "@/components/AttackGraphCanvas";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type {
  AttackGraphResponse,
  BreachSimulationResponse,
  GraphEdgeData,
  GraphNodeData,
} from "@/types/aegis";

const ALL_NODE_TYPES = [
  { key: "third_party", label: "3rd & 4th Parties" },
  { key: "asset", label: "Bank Assets" },
  { key: "api", label: "APIs" },
  { key: "technology", label: "Technologies" },
  { key: "vulnerability", label: "CVEs" },
  { key: "organization", label: "Org Root" },
];

function extractConciseFacts(node: GraphNodeData): Array<{ label: string; value: string; alert?: boolean }> {
  const m = node.metadata || {};
  const facts: Array<{ label: string; value: string; alert?: boolean }> = [];

  if (node.node_type === "third_party") {
    if (m.tier) facts.push({ label: "Tier", value: String(m.tier), alert: m.tier === "4th-Party" });
    if (m.category) facts.push({ label: "Category", value: String(m.category) });
    if (m.domain) facts.push({ label: "Domain", value: String(m.domain) });
    facts.push({ label: "Risk Score", value: `${Math.round(node.risk_score)} / 100`, alert: node.risk_score >= 60 });
  } else if (node.node_type === "asset") {
    if (m.environment) {
      facts.push({
        label: "Environment",
        value: String(m.environment),
        alert: Boolean(m.is_exposed_non_prod),
      });
    }
    facts.push({
      label: "WAF / CDN",
      value: m.cdn_waf ? String(m.cdn_waf) : "None (Direct Exposure)",
      alert: !m.cdn_waf,
    });
    facts.push({
      label: "Inventory",
      value: m.is_shadow ? "Shadow Asset (Uninventoried)" : "Known CMDB Asset",
      alert: Boolean(m.is_shadow),
    });
    if (typeof m.attribution_confidence === "number") {
      facts.push({
        label: "Attribution",
        value: `${Math.round(m.attribution_confidence * 100)}% confidence`,
      });
    }
  } else if (node.node_type === "api") {
    if (m.protocol) facts.push({ label: "Protocol", value: String(m.protocol) });
    if (m.exposure_level) {
      facts.push({
        label: "Exposure",
        value: String(m.exposure_level),
        alert: m.exposure_level === "Internal-Leaked",
      });
    }
    if (m.auth_mechanism) facts.push({ label: "Auth", value: String(m.auth_mechanism) });
    facts.push({
      label: "Status",
      value: m.is_shadow_api ? "Undocumented Shadow API" : "Documented API",
      alert: Boolean(m.is_shadow_api),
    });
  } else if (node.node_type === "vulnerability") {
    if (m.ai_verdict) {
      facts.push({
        label: "AI Verdict",
        value: String(m.ai_verdict),
        alert: m.ai_verdict === "Likely Exploitable",
      });
    }
    if (typeof m.cvss_score === "number") {
      facts.push({ label: "CVSS", value: formatFixed(m.cvss_score, 1) });
    }
    if (typeof m.epss_score === "number") {
      facts.push({
        label: "EPSS",
        value: formatPercent(m.epss_score, { isRatio: true, decimals: 1 }),
        alert: m.epss_score >= 0.5,
      });
    }
    facts.push({
      label: "CISA KEV",
      value: m.is_cisa_kev ? "Actively Exploited" : "Not Listed",
      alert: Boolean(m.is_cisa_kev),
    });
  } else {
    facts.push({ label: "Node Type", value: node.node_type.replace("_", " ") });
    if (node.risk_score > 0) {
      facts.push({ label: "Risk Score", value: `${Math.round(node.risk_score)} / 100` });
    }
  }

  return facts;
}

function AttackGraphWorkspaceInner() {
  const searchParams = useSearchParams();
  const initialSimQuery = searchParams.get("simulate");

  const {
    loadingInit,
    backendOnline,
    selectedOrg,
    latestScan,
    scanMode,
    refreshToken,
    notify,
    evidenceDrawer,
    openEvidence,
  } = useAegis();
  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  const [graph, setGraph] = useState<AttackGraphResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [viewMode, setViewMode] = useState<GraphViewMode>("focused");
  const [isolateBlast, setIsolateBlast] = useState(false);
  const [panelCollapsed, setPanelCollapsed] = useState(false);
  const [isFullscreen, setIsFullscreen] = useState(false);

  const [visibleTypes, setVisibleTypes] = useState<Set<string>>(
    () => new Set(["third_party", "asset", "api", "vulnerability", "organization"])
  );

  const [targetQuery, setTargetQuery] = useState<string>(
    initialSimQuery || "cdnjs.cloudflare.com"
  );
  const [simulating, setSimulating] = useState(false);
  const [simulation, setSimulation] = useState<BreachSimulationResponse | null>(null);
  const [showRawSimEvidence, setShowRawSimEvidence] = useState(false);
  const [showRawInspectorJson, setShowRawInspectorJson] = useState(false);

  const [selectedNode, setSelectedNode] = useState<GraphNodeData | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<GraphEdgeData | null>(null);

  // Escape key exits fullscreen presentation mode cleanly (unless EvidenceDrawer is open on top)
  useEffect(() => {
    if (!isFullscreen || evidenceDrawer) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setIsFullscreen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [isFullscreen, evidenceDrawer]);

  const runSimulation = useCallback(
    async (orgId: string, query: string) => {
      if (!query.trim()) return;
      setSimulating(true);
      setSelectedEdge(null);
      try {
        const res = await aegisApi.simulateBreach(orgId, query.trim());
        setSimulation(res);
        setSelectedNode(res.simulated_entry_node);
        setShowRawSimEvidence(false);
        setShowRawInspectorJson(false);
        setVisibleTypes((prev) => {
          const next = new Set(prev);
          for (const n of res.blast_radius_nodes) next.add(n.node_type);
          return next;
        });
        notify(
          `Breach simulated on ${res.simulated_entry_node.label}: ${res.blast_radius_summary.impacted_asset_count} bank assets impacted.`,
          "coral"
        );
      } catch (err) {
        notify(err instanceof Error ? err.message : "Breach simulation failed", "coral");
      } finally {
        setSimulating(false);
      }
    },
    [notify]
  );

  const loadGraph = useCallback(async () => {
    if (!selectedOrg) {
      setGraph(null);
      setSimulation(null);
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await aegisApi.getAttackGraph(selectedOrg.id);
      setGraph(res);
      if (initialSimQuery) {
        setTargetQuery(initialSimQuery);
        void runSimulation(selectedOrg.id, initialSimQuery);
      } else {
        const defaultVendor = res.nodes
          .filter((n) => n.node_type === "third_party")
          .sort((a, b) => b.risk_score - a.risk_score)[0];
        if (defaultVendor) {
          setTargetQuery(String(defaultVendor.metadata?.domain || defaultVendor.id));
        }
      }
    } catch (err) {
      setGraph(null);
      setErrorMsg(err instanceof Error ? err.message : "Failed to load attack surface graph.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrg, initialSimQuery, runSimulation]);

  useEffect(() => {
    void loadGraph();
  }, [loadGraph, refreshToken]);

  const nodeById = useMemo(() => {
    const map = new Map<string, GraphNodeData>();
    if (graph) {
      for (const n of graph.nodes) map.set(n.id, n);
    }
    return map;
  }, [graph]);

  // Direct relationships for the currently selected node (for concise inspector navigation)
  const selectedNodeConnections = useMemo(() => {
    if (!graph || !selectedNode) return [];
    const out: Array<{ edge: GraphEdgeData; peer: GraphNodeData; direction: "outgoing" | "incoming" }> = [];
    for (const e of graph.edges) {
      if (e.source === selectedNode.id) {
        const peer = nodeById.get(e.target);
        if (peer) out.push({ edge: e, peer, direction: "outgoing" });
      } else if (e.target === selectedNode.id) {
        const peer = nodeById.get(e.source);
        if (peer) out.push({ edge: e, peer, direction: "incoming" });
      }
    }
    return out.slice(0, 10);
  }, [graph, selectedNode, nodeById]);

  const quickSimCandidates = useMemo(() => {
    if (!graph) return [];
    const vendors = graph.nodes
      .filter((n) => n.node_type === "third_party")
      .sort((a, b) => b.risk_score - a.risk_score)
      .slice(0, 8);
    const riskyAssets = graph.nodes
      .filter((n) => n.node_type === "asset" && Boolean(n.metadata?.is_exposed_non_prod))
      .slice(0, 2);
    return [...vendors, ...riskyAssets];
  }, [graph]);

  const toggleNodeType = (key: string) => {
    setVisibleTypes((prev) => {
      const next = new Set(prev);
      if (next.has(key) && next.size > 1) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  const handleResetSimulation = () => {
    setSimulation(null);
    setIsolateBlast(false);
    setSelectedNode(null);
    setSelectedEdge(null);
    setShowRawSimEvidence(false);
    setShowRawInspectorJson(false);
  };

  const conciseNodeFacts = useMemo(
    () => (selectedNode ? extractConciseFacts(selectedNode) : []),
    [selectedNode]
  );

  return (
    <div className="bg-white pb-14 pt-6">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        {/* Compact Workspace Header */}
        <div className="flex flex-col justify-between gap-4 border-b border-[rgba(10,22,40,0.10)] pb-5 lg:flex-row lg:items-end">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                02 · DIGITAL ATTACK SURFACE GRAPH &amp; BLAST RADIUS
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px]">
              Blast Radius &amp; Breach Simulator
            </h1>
            <p className="mt-1 max-w-2xl text-sm text-[#3B4C66]">
              Click any node to highlight its relationships, or select a 3rd/4th-party vendor to
              simulate downstream blast radius.
            </p>
          </div>

          {graph && (
            <div className="flex flex-wrap items-center gap-4 font-mono text-xs text-[#3B4C66] tabular-nums">
              <span>
                NODES: <strong className="text-[#0A1628]">{graph.stats.total_nodes}</strong>
              </span>
              <span>
                EDGES: <strong className="text-[#0A1628]">{graph.stats.total_edges}</strong>
              </span>
              <span>
                3RD-PARTY ENDPOINTS:{" "}
                <strong className="text-[#0038A8]">{graph.stats.third_party_vendors}</strong>
              </span>
              <span>
                4TH-PARTY ENDPOINTS:{" "}
                <strong className="text-[#FF4D2E]">{graph.stats.fourth_party_vendors}</strong>
              </span>
            </div>
          )}
        </div>

        {loadingInit || (loading && !graph) ? (
          <div className="mt-8 h-[560px] animate-pulse rounded-2xl bg-[#031338]/10 lg:h-[660px]" />
        ) : errorMsg ? (
          <div className="mt-8 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[#FF4D2E]/30 bg-[#FFF1EE] px-5 py-4 text-sm text-[#0A1628]">
            <span className="flex items-center gap-2">
              <AlertTriangle className="h-4 w-4 text-[#FF4D2E]" />
              {errorMsg}
            </span>
            <button
              type="button"
              onClick={() => void loadGraph()}
              className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm hover:bg-[#FF4D2E] hover:text-white"
            >
              <RefreshCw className="h-3 w-3" />
              Retry
            </button>
          </div>
        ) : !backendOnline || !selectedOrg || !graph ? (
          <div className="mt-8">
            <EmptyStateBanner />
          </div>
        ) : graph ? (
          <>
            {/* Breach Simulator, View Mode & Presentation Controls */}
            <div className="mt-5 flex flex-col gap-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4">
              {/* Row 1: View Mode + Presentation Controls + Breach Simulator */}
              <div className="flex flex-col justify-between gap-3 xl:flex-row xl:items-center">
                <div className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row sm:flex-wrap sm:items-center">
                  <div className="grid h-10 w-full grid-cols-2 items-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white p-0.5 sm:inline-flex sm:h-9 sm:w-auto">
                    <button
                      type="button"
                      aria-pressed={viewMode === "focused"}
                      onClick={() => setViewMode("focused")}
                      className={`inline-flex h-9 items-center justify-center gap-1.5 whitespace-nowrap rounded-full px-3 text-xs font-medium transition-all duration-200 sm:h-8 sm:px-3.5 ${
                        viewMode === "focused"
                          ? "bg-[#0038A8] text-white"
                          : "text-[#3B4C66] hover:text-[#0A1628]"
                      }`}
                    >
                      <Crosshair className="h-3.5 w-3.5 shrink-0" />
                      Focused View
                    </button>
                    <button
                      type="button"
                      aria-pressed={viewMode === "full"}
                      onClick={() => setViewMode("full")}
                      className={`inline-flex h-9 items-center justify-center gap-1.5 whitespace-nowrap rounded-full px-3 text-xs font-medium transition-all duration-200 sm:h-8 sm:px-3.5 ${
                        viewMode === "full"
                          ? "bg-[#0038A8] text-white"
                          : "text-[#3B4C66] hover:text-[#0A1628]"
                      }`}
                    >
                      <Layers className="h-3.5 w-3.5 shrink-0" />
                      Full ({graph.stats.total_nodes})
                    </button>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {simulation && (
                      <button
                        type="button"
                        onClick={() => setIsolateBlast((prev) => !prev)}
                        className={`inline-flex min-h-[36px] items-center gap-1.5 whitespace-nowrap rounded-full px-3.5 text-xs font-semibold transition-all duration-200 ${
                          isolateBlast
                            ? "bg-[#FF4D2E] text-white"
                            : "border border-[#FF4D2E]/40 bg-white text-[#D9381E] hover:bg-[#FFF1EE]"
                        }`}
                      >
                        {isolateBlast ? "Blast Subgraph Only" : "Isolate Blast"}
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => setPanelCollapsed((v) => !v)}
                      className="hidden h-9 items-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.12)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] lg:inline-flex"
                    >
                      {panelCollapsed ? (
                        <>
                          <PanelRightOpen className="h-3.5 w-3.5" />
                          Show Details
                        </>
                      ) : (
                        <>
                          <PanelRightClose className="h-3.5 w-3.5" />
                          Expand Canvas
                        </>
                      )}
                    </button>

                    <button
                      type="button"
                      onClick={() => setIsFullscreen(true)}
                      className="inline-flex min-h-[36px] flex-1 items-center justify-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.12)] bg-white px-3.5 text-xs font-medium text-[#0038A8] transition-all duration-200 hover:bg-[#0038A8] hover:text-white sm:flex-none"
                    >
                      <Maximize2 className="h-3.5 w-3.5 shrink-0" />
                      Presentation Mode
                    </button>
                  </div>
                </div>

                <div className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row sm:flex-wrap sm:items-center">
                  <select
                    value={targetQuery}
                    onChange={(e) => setTargetQuery(e.target.value)}
                    aria-label="Select vendor or node to simulate breach"
                    className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 font-mono text-xs text-[#0A1628] transition-colors duration-200 focus:border-[#FF4D2E] focus:outline-none focus:ring-2 focus:ring-[#FF4D2E]/15 sm:h-9 sm:w-auto sm:max-w-[230px]"
                  >
                    {quickSimCandidates.map((c) => {
                      const domain = String(c.metadata?.domain || c.metadata?.hostname || c.id);
                      const tier = c.metadata?.tier ? ` (${c.metadata.tier})` : "";
                      return (
                        <option key={c.id} value={domain}>
                          {c.label}
                          {tier}
                        </option>
                      );
                    })}
                  </select>

                  <div className="flex w-full items-center gap-2 sm:w-auto">
                    <button
                      type="button"
                      disabled={simulating}
                      onClick={() => void runSimulation(selectedOrg.id, targetQuery)}
                      className="inline-flex h-10 flex-1 items-center justify-center gap-1.5 whitespace-nowrap rounded-full bg-[#FF4D2E] px-4 text-xs font-semibold text-white transition-all duration-200 hover:bg-[#E03D20] hover:shadow-sm active:scale-[0.98] disabled:opacity-50 sm:h-9 sm:flex-none"
                    >
                      {simulating ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Flame className="h-3.5 w-3.5" />
                      )}
                      Simulate Breach
                    </button>

                    {(simulation || selectedNode || selectedEdge) && (
                      <button
                        type="button"
                        onClick={handleResetSimulation}
                        className="inline-flex h-10 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] sm:h-9 sm:px-3"
                      >
                        <RotateCcw className="h-3.5 w-3.5" />
                        Reset
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {/* Row 2: Horizontally Scrollable Layer Filter Pills on Mobile */}
              <div className="flex flex-nowrap items-center gap-2 overflow-x-auto no-scrollbar border-t border-[rgba(10,22,40,0.08)] -mx-1 px-1 pb-1 pt-3 sm:flex-wrap sm:overflow-visible">
                <span className="shrink-0 font-mono text-[10px] uppercase tracking-wider text-[#3B4C66]">
                  Layers:
                </span>
                {ALL_NODE_TYPES.map((t) => {
                  const active = visibleTypes.has(t.key);
                  return (
                    <button
                      key={t.key}
                      type="button"
                      aria-pressed={active}
                      onClick={() => toggleNodeType(t.key)}
                      className={`inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full px-3 text-xs font-medium transition-all duration-200 ${
                        active
                          ? "bg-[#0A1628] text-white"
                          : "border border-[rgba(10,22,40,0.12)] bg-white text-[#3B4C66] hover:border-[#0A1628]/30 hover:text-[#0A1628]"
                      }`}
                    >
                      {t.label}
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Canvas + Collapsible Right-Hand Details Panel */}
            <div className="mt-5 grid grid-cols-1 gap-5 transition-all duration-300 lg:grid-cols-12">
              <div
                className={`min-w-0 transition-all duration-300 ${
                  panelCollapsed ? "lg:col-span-12" : "lg:col-span-8"
                }`}
              >
                <AttackGraphCanvas
                  graph={graph}
                  visibleTypes={visibleTypes}
                  viewMode={viewMode}
                  isolateBlast={isolateBlast}
                  simulation={simulation}
                  selectedNodeId={selectedNode?.id || null}
                  panelCollapsed={panelCollapsed}
                  isFullscreen={isFullscreen}
                  dataSourceShortLabel={dataSource.shortLabel}
                  onToggleFullscreen={() => setIsFullscreen((v) => !v)}
                  onSwitchViewMode={(mode) => setViewMode(mode)}
                  onSelectNode={(n) => {
                    setSelectedNode(n);
                    setSelectedEdge(null);
                    setShowRawInspectorJson(false);
                    const q = String(n.metadata?.domain || n.metadata?.hostname || n.id);
                    setTargetQuery(q);
                    if (n.node_type === "third_party") {
                      void runSimulation(selectedOrg.id, q);
                    }
                  }}
                  onSelectEdge={(e) => {
                    setSelectedEdge(e);
                    setSelectedNode(null);
                    setShowRawInspectorJson(false);
                  }}
                  onClearSelection={() => {
                    if (!simulation) {
                      setSelectedNode(null);
                      setSelectedEdge(null);
                    }
                  }}
                  onResetAll={handleResetSimulation}
                />
              </div>

              {/* Collapsible Right-Hand Concise Details Panel (Stacks cleanly below on < lg) */}
              {!panelCollapsed && (
                <div className="flex min-w-0 flex-col gap-4 lg:col-span-4">
                  {/* Active Breach Simulation Concise Summary */}
                  {simulation ? (
                    <div className="rounded-2xl border border-[#FF4D2E]/40 bg-white p-5 shadow-[0_1px_3px_rgba(10,22,40,0.05)]">
                      <div className="flex items-start justify-between gap-2 border-b border-[rgba(10,22,40,0.08)] pb-3.5">
                        <div className="min-w-0">
                          <span className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#D9381E]">
                            <ShieldAlert className="h-3.5 w-3.5" />
                            BLAST RADIUS SUMMARY
                          </span>
                          <h2 className="mt-1 truncate font-display text-lg font-semibold text-[#0A1628]">
                            {simulation.simulated_entry_node.label}
                          </h2>
                        </div>
                        <span className="inline-flex h-6 shrink-0 items-center rounded-full bg-[#FFF1EE] px-2.5 font-mono text-[10px] font-semibold text-[#D9381E]">
                          {simulation.blast_radius_summary.impacted_asset_count} PORTALS
                        </span>
                      </div>

                      <div className="mt-3.5 grid grid-cols-3 gap-2">
                        <div className="rounded-xl bg-[#FFF1EE] p-3">
                          <p className="font-mono text-[9px] uppercase text-[#3B4C66]">
                            Prod Portals
                          </p>
                          <p className="mt-0.5 font-display text-2xl font-bold text-[#FF4D2E] tabular-nums">
                            {simulation.blast_radius_summary.impacted_production_asset_count}
                          </p>
                        </div>
                        <div className="rounded-xl bg-[#F7F9FC] p-3">
                          <p className="font-mono text-[9px] uppercase text-[#3B4C66]">
                            Total Assets
                          </p>
                          <p className="mt-0.5 font-display text-2xl font-bold text-[#0A1628] tabular-nums">
                            {simulation.blast_radius_summary.impacted_asset_count}
                          </p>
                        </div>
                        <div className="rounded-xl bg-[#F7F9FC] p-3">
                          <p className="font-mono text-[9px] uppercase text-[#3B4C66]">
                            APIs Hit
                          </p>
                          <p className="mt-0.5 font-display text-2xl font-bold text-[#0038A8] tabular-nums">
                            {simulation.blast_radius_summary.impacted_api_count}
                          </p>
                        </div>
                      </div>

                      <p className="mt-3.5 text-xs leading-relaxed text-[#0A1628]">
                        {simulation.impact_narrative}
                      </p>

                      {/* Top Attack Paths (natural page scroll on mobile, capped on desktop) */}
                      <div className="mt-4 border-t border-[rgba(10,22,40,0.08)] pt-3.5">
                        <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#3B4C66]">
                          Top Attack Paths ({simulation.attack_paths.length})
                        </p>
                        <div className="mt-2 space-y-2 lg:max-h-44 lg:overflow-y-auto lg:pr-1">
                          {simulation.attack_paths.slice(0, 4).map((path, idx) => (
                            <div
                              key={idx}
                              className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-2.5"
                            >
                              <div className="flex items-center justify-between font-mono text-[10px]">
                                <span className="font-semibold text-[#0038A8]">
                                  #{idx + 1} · {path.hop_count} HOPS
                                </span>
                                <span className="font-semibold text-[#D9381E]">
                                  CRIT {path.business_criticality}
                                </span>
                              </div>
                              <p className="mt-1 break-all font-mono text-[11px] leading-snug text-[#0A1628] sm:break-words">
                                {path.path_summary}
                              </p>
                            </div>
                          ))}
                        </div>
                      </div>

                      {/* Concise Remediation Checklist */}
                      <div className="mt-4 border-t border-[rgba(10,22,40,0.08)] pt-3.5">
                        <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#0038A8]">
                          Remediation Actions
                        </p>
                        <ul className="mt-2 space-y-1.5">
                          {simulation.remediation_playbook.slice(0, 4).map((step, idx) => (
                            <li
                              key={idx}
                              className="flex items-start gap-2 text-xs leading-relaxed text-[#0A1628]"
                            >
                              <CheckCircle2 className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#0038A8]" />
                              <span>{step}</span>
                            </li>
                          ))}
                        </ul>
                      </div>

                      {/* Collapsible Raw Evidence */}
                      <div className="mt-4 flex flex-wrap items-center justify-between gap-2 border-t border-[rgba(10,22,40,0.08)] pt-3.5">
                        <button
                          type="button"
                          onClick={() => setShowRawSimEvidence((v) => !v)}
                          className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] px-3 text-xs font-medium text-[#0A1628] transition-colors hover:border-[#0038A8] hover:text-[#0038A8]"
                        >
                          <FileJson className="h-3.5 w-3.5" />
                          {showRawSimEvidence ? "Hide JSON" : "Raw Evidence"}
                          {showRawSimEvidence ? (
                            <ChevronUp className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronDown className="h-3.5 w-3.5" />
                          )}
                        </button>

                        <button
                          type="button"
                          onClick={() =>
                            openEvidence({
                              title: `Breach Simulation · ${simulation.simulated_entry_node.label}`,
                              subtitle: `${simulation.blast_radius_summary.impacted_asset_count} impacted assets · ${simulation.blast_radius_edges.length} traversed edges`,
                              badge: `${simulation.blast_radius_summary.impacted_production_asset_count} PROD PORTALS`,
                              badgeTone:
                                simulation.blast_radius_summary.impacted_production_asset_count > 0
                                  ? "coral"
                                  : "cobalt",
                              summary: simulation.impact_narrative,
                              severity:
                                simulation.blast_radius_summary.impacted_production_asset_count > 0
                                  ? "Critical"
                                  : "High",
                              priority: `${simulation.blast_radius_summary.impacted_asset_count} Assets · ${simulation.blast_radius_summary.impacted_api_count} APIs`,
                              evidenceSource:
                                "Attack Surface Graph Traversal (NetworkX over stored dependency edges)",
                              provenanceKind: "deterministic_rule",
                              provenanceNote:
                                "Computed deterministically via directed graph traversal from the selected vendor/node across stored passive dependency edges.",
                              observations: simulation.attack_paths.slice(0, 6).map((p, idx) => ({
                                label: `Attack Path #${idx + 1} (${p.hop_count} hops)`,
                                detail: p.path_summary,
                                source: `Criticality ${p.business_criticality}`,
                              })),
                              classificationExplanation: simulation.impact_narrative,
                              remediationSteps: simulation.remediation_playbook,
                              lastUpdated:
                                latestScan?.completed_at || latestScan?.started_at || null,
                              humanReviewStatus:
                                "Not yet reviewed (automated blast-radius simulation)",
                              json: {
                                simulated_entry_node: simulation.simulated_entry_node,
                                blast_radius_summary: simulation.blast_radius_summary,
                                attack_paths: simulation.attack_paths.slice(0, 6),
                                blast_radius_edges: simulation.blast_radius_edges.slice(0, 12),
                              },
                            })
                          }
                          className="inline-flex items-center gap-1 text-xs font-semibold text-[#0038A8] hover:underline"
                        >
                          Full Drawer <ArrowRight className="h-3 w-3" />
                        </button>
                      </div>

                      {showRawSimEvidence && (
                        <pre className="mt-3 max-h-56 overflow-x-auto whitespace-pre-wrap break-all rounded-xl bg-[#031338] p-3 font-mono text-xs leading-relaxed text-[#CFE0FF]">
                          {JSON.stringify(
                            {
                              entry_node: simulation.simulated_entry_node,
                              blast_radius_summary: simulation.blast_radius_summary,
                              evidence_edges: simulation.blast_radius_edges
                                .slice(0, 8)
                                .map((e) => ({
                                  source: e.source,
                                  target: e.target,
                                  relationship: e.relationship,
                                  evidence: e.evidence_json,
                                })),
                            },
                            null,
                            2
                          )}
                        </pre>
                      )}
                    </div>
                  ) : !selectedNode && !selectedEdge ? (
                    <div className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-5">
                      <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#0038A8]">
                        GRAPH INSPECTOR
                      </p>
                      <h2 className="mt-1 font-display text-lg font-semibold text-[#0A1628]">
                        Select any node or relationship
                      </h2>
                      <p className="mt-1.5 text-xs leading-relaxed text-[#3B4C66]">
                        Click an asset, API, or CVE to highlight its direct connections, or click
                        any 3rd/4th-party vendor like{" "}
                        <code className="font-mono text-[#0038A8]">cdnjs.cloudflare.com</code> to
                        simulate a transitive supply-chain breach.
                      </p>
                    </div>
                  ) : null}

                  {/* Concise Selected Node / Edge Inspector */}
                  {(selectedNode || selectedEdge) && (
                    <div className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-white p-5 shadow-[0_1px_3px_rgba(10,22,40,0.04)]">
                      <div className="flex items-start justify-between gap-2 border-b border-[rgba(10,22,40,0.08)] pb-3">
                        <div className="min-w-0">
                          <span className="font-mono text-[10px] font-semibold uppercase tracking-[0.12em] text-[#3B4C66]">
                            {selectedNode
                              ? `NODE SUMMARY · ${selectedNode.node_type.replace("_", " ")}`
                              : `RELATIONSHIP · ${selectedEdge?.relationship}`}
                          </span>
                          <h3 className="mt-1 truncate font-display text-base font-semibold text-[#0A1628]">
                            {selectedNode
                              ? selectedNode.label
                              : `${nodeById.get(selectedEdge?.source || "")?.label || selectedEdge?.source} -> ${
                                  nodeById.get(selectedEdge?.target || "")?.label || selectedEdge?.target
                                }`}
                          </h3>
                        </div>

                        {selectedEdge && (
                          <span className="inline-flex h-6 shrink-0 items-center rounded-full bg-[#0038A8]/10 px-2.5 font-mono text-[10px] font-semibold text-[#0038A8]">
                            {formatPercent(selectedEdge.confidence_score, { isRatio: true, decimals: 0 })} CONF
                          </span>
                        )}
                      </div>

                      {/* Concise Structured Key-Value Summary */}
                      {selectedNode && conciseNodeFacts.length > 0 && (
                        <div className="mt-3 grid grid-cols-2 gap-2">
                          {conciseNodeFacts.map((fact) => (
                            <div
                              key={fact.label}
                              className="rounded-xl border border-[rgba(10,22,40,0.07)] bg-[#F7F9FC] px-3 py-2"
                            >
                              <p className="font-mono text-[9px] uppercase tracking-wider text-[#3B4C66]">
                                {fact.label}
                              </p>
                              <p
                                className={`mt-0.5 truncate text-xs font-semibold ${
                                  fact.alert ? "text-[#D9381E]" : "text-[#0A1628]"
                                }`}
                              >
                                {fact.value}
                              </p>
                            </div>
                          ))}
                        </div>
                      )}

                      {/* Direct Connected Relationships (Clickable to Navigate) */}
                      {selectedNode && selectedNodeConnections.length > 0 && (
                        <div className="mt-3.5 border-t border-[rgba(10,22,40,0.08)] pt-3">
                          <p className="inline-flex items-center gap-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#3B4C66]">
                            <Link2 className="h-3 w-3 text-[#0038A8]" />
                            Connected Relationships ({selectedNodeConnections.length})
                          </p>
                          <div className="mt-2 space-y-1.5 lg:max-h-40 lg:overflow-y-auto lg:pr-1">
                            {selectedNodeConnections.map(({ edge, peer, direction }) => (
                              <button
                                key={edge.id}
                                type="button"
                                onClick={() => {
                                  setSelectedNode(peer);
                                  setSelectedEdge(null);
                                  setShowRawInspectorJson(false);
                                }}
                                className="flex w-full items-center justify-between gap-2 rounded-lg border border-[rgba(10,22,40,0.07)] bg-[#F7F9FC] px-2.5 py-1.5 text-left transition-colors hover:border-[#0038A8]/40 hover:bg-white"
                              >
                                <span className="truncate text-xs font-medium text-[#0A1628]">
                                  {peer.label}
                                </span>
                                <span className="shrink-0 font-mono text-[10px] text-[#0038A8]">
                                  {direction === "outgoing" ? "->" : "<-"} {edge.relationship}
                                </span>
                              </button>
                            ))}
                          </div>
                        </div>
                      )}

                      {/* Action Buttons */}
                      <div className="mt-3.5 flex flex-wrap items-center gap-2 border-t border-[rgba(10,22,40,0.08)] pt-3.5">
                        {selectedNode && selectedNode.node_type !== "organization" && (
                          <button
                            type="button"
                            onClick={() =>
                              void runSimulation(
                                selectedOrg.id,
                                String(
                                  selectedNode.metadata?.domain ||
                                    selectedNode.metadata?.hostname ||
                                    selectedNode.id
                                )
                              )
                            }
                            className="inline-flex h-8 items-center gap-1.5 rounded-full bg-[#FF4D2E] px-3 text-xs font-semibold text-white transition-colors hover:bg-[#E03D20]"
                          >
                            <GitFork className="h-3.5 w-3.5" />
                            Simulate Breach
                          </button>
                        )}

                        <button
                          type="button"
                          onClick={() => setShowRawInspectorJson((v) => !v)}
                          className="inline-flex h-8 items-center gap-1 rounded-full border border-[rgba(10,22,40,0.14)] px-3 text-xs font-medium text-[#0A1628] transition-colors hover:border-[#0038A8] hover:text-[#0038A8]"
                        >
                          <FileJson className="h-3.5 w-3.5" />
                          {showRawInspectorJson ? "Hide JSON" : "Raw JSON"}
                        </button>

                        <button
                          type="button"
                          onClick={() =>
                            openEvidence({
                              title: selectedNode
                                ? selectedNode.label
                                : selectedEdge?.relationship || "Relationship",
                              subtitle: selectedNode
                                ? `Graph Node (${selectedNode.node_type.replace("_", " ")})`
                                : `Dependency Edge · ${selectedEdge?.relationship}`,
                              badge: selectedNode
                                ? selectedNode.node_type.replace("_", " ")
                                : selectedEdge?.relationship,
                              badgeTone:
                                selectedNode && selectedNode.risk_score >= 60 ? "coral" : "cobalt",
                              summary: selectedNode
                                ? `${selectedNode.label} (${selectedNode.node_type.replace("_", " ")}) connected via ${selectedNodeConnections.length} stored relationship(s).`
                                : `Directed dependency edge (${selectedEdge?.relationship}) connecting ${nodeById.get(selectedEdge?.source || "")?.label || selectedEdge?.source} to ${nodeById.get(selectedEdge?.target || "")?.label || selectedEdge?.target}.`,
                              severity:
                                selectedNode && selectedNode.risk_score >= 70
                                  ? "High"
                                  : selectedNode && selectedNode.risk_score >= 40
                                    ? "Medium"
                                    : undefined,
                              priority:
                                selectedNode && selectedNode.risk_score > 0
                                  ? `Node Risk ${Math.round(selectedNode.risk_score)} / 100`
                                  : undefined,
                              confidence: selectedEdge?.confidence_score,
                              evidenceSource: "Stored Attack Surface Dependency Graph",
                              provenanceKind: "deterministic_rule",
                              observations: selectedNode
                                ? conciseNodeFacts.map((f) => ({
                                    label: f.label,
                                    detail: f.value,
                                  }))
                                : [
                                    {
                                      label: "Relationship",
                                      detail: `${selectedEdge?.source} -> ${selectedEdge?.target} (${selectedEdge?.relationship})`,
                                    },
                                  ],
                              lastUpdated:
                                latestScan?.completed_at || latestScan?.started_at || null,
                              humanReviewStatus: "Not yet reviewed (automated graph node)",
                              json: selectedNode
                                ? selectedNode.metadata
                                : selectedEdge?.evidence_json || {},
                            })
                          }
                          className="inline-flex h-8 items-center gap-1 rounded-full border border-[rgba(10,22,40,0.14)] px-3 text-xs font-medium text-[#0038A8] transition-colors hover:border-[#0038A8]"
                        >
                          Drawer
                        </button>
                      </div>

                      {showRawInspectorJson && (
                        <pre className="mt-3 max-h-56 overflow-x-auto whitespace-pre-wrap break-all rounded-xl bg-[#F7F9FC] p-3 font-mono text-xs leading-relaxed text-[#0A1628]">
                          {JSON.stringify(
                            selectedNode ? selectedNode.metadata : selectedEdge?.evidence_json,
                            null,
                            2
                          )}
                        </pre>
                      )}
                    </div>
                  )}
                </div>
              )}
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}

export default function AttackGraphPage() {
  return (
    <Suspense
      fallback={
        <div className="mx-auto max-w-[1360px] px-4 py-12 sm:px-6 lg:px-8">
          <div className="h-[660px] animate-pulse rounded-2xl bg-[#031338]/10" />
        </div>
      }
    >
      <AttackGraphWorkspaceInner />
    </Suspense>
  );
}
