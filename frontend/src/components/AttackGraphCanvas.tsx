"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  ReactFlow,
  ReactFlowProvider,
  Background,
  BackgroundVariant,
  MiniMap,
  Handle,
  Position,
  MarkerType,
  useNodesInitialized,
  useReactFlow,
  useViewport,
  type Node,
  type Edge,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Plus,
  Minus,
  Maximize2,
  Minimize2,
  RotateCcw,
  Map as MapIcon,
  Scan,
  Eye,
  EyeOff,
} from "lucide-react";
import type {
  AttackGraphResponse,
  BreachSimulationResponse,
  GraphEdgeData,
  GraphNodeData,
} from "@/types/aegis";

export type GraphViewMode = "focused" | "full";

interface CustomNodeData extends Record<string, unknown> {
  raw: GraphNodeData;
  isBreachOrigin: boolean;
  isInBlastRadius: boolean;
  isSelected: boolean;
  isConnectedNeighbor: boolean;
  isDimmed: boolean;
  connectionCount: number;
}

const NODE_TYPE_STYLES: Record<
  string,
  {
    tag: string;
    dot: string;
    border: string;
    bg: string;
    text: string;
    subtext: string;
  }
> = {
  organization: {
    tag: "ORG ROOT",
    dot: "bg-white",
    border: "border-[#93C5FD]",
    bg: "bg-[#0038A8]",
    text: "text-white",
    subtext: "text-[#E2ECFF]",
  },
  asset_prod: {
    tag: "PROD ASSET",
    dot: "bg-[#60A5FA]",
    border: "border-[#93C5FD]/80",
    bg: "bg-[#0A296E]",
    text: "text-white",
    subtext: "text-[#CFE0FF]",
  },
  asset_shadow: {
    tag: "SHADOW / NON-PROD",
    dot: "bg-[#FF4D2E]",
    border: "border-[#FF6B52]",
    bg: "bg-[#2C1538]",
    text: "text-white",
    subtext: "text-[#FFD6CE]",
  },
  api: {
    tag: "API ENDPOINT",
    dot: "bg-[#93C5FD]",
    border: "border-[#93C5FD]/65",
    bg: "bg-[#08215C]",
    text: "text-white",
    subtext: "text-[#C3D8FA]",
  },
  api_shadow: {
    tag: "SHADOW API",
    dot: "bg-[#FF4D2E]",
    border: "border-[#FF6B52]",
    bg: "bg-[#2A1436]",
    text: "text-white",
    subtext: "text-[#FFD1C9]",
  },
  technology: {
    tag: "TECH STACK",
    dot: "bg-[#CBD5E1]",
    border: "border-white/35",
    bg: "bg-[#0C2459]",
    text: "text-[#F1F5FF]",
    subtext: "text-[#B8CCF0]",
  },
  vulnerability: {
    tag: "ASSESSED CVE",
    dot: "bg-[#FF4D2E]",
    border: "border-[#FF6B52]",
    bg: "bg-[#351128]",
    text: "text-white",
    subtext: "text-[#FFD1C9]",
  },
  third_party_3: {
    tag: "3RD-PARTY VENDOR",
    dot: "bg-[#38BDF8]",
    border: "border-[#38BDF8]/85",
    bg: "bg-[#082A74]",
    text: "text-white",
    subtext: "text-[#CBEBFF]",
  },
  third_party_4: {
    tag: "4TH-PARTY CDN",
    dot: "bg-[#F59E0B]",
    border: "border-[#FCD34D]/90",
    bg: "bg-[#1E2356]",
    text: "text-white",
    subtext: "text-[#FEF08A]",
  },
};

const LEGEND_ITEMS = [
  { color: "#F59E0B", label: "4th-Party CDN" },
  { color: "#38BDF8", label: "3rd-Party Vendor" },
  { color: "#FFFFFF", label: "Org Root" },
  { color: "#60A5FA", label: "Prod Asset / API" },
  { color: "#FF4D2E", label: "Shadow / CVE / Blast" },
];

function resolveStyleKey(raw: GraphNodeData): string {
  const meta = raw.metadata || {};
  if (raw.node_type === "asset") {
    return meta.is_shadow || meta.is_exposed_non_prod ? "asset_shadow" : "asset_prod";
  }
  if (raw.node_type === "api") {
    return meta.is_shadow_api ? "api_shadow" : "api";
  }
  if (raw.node_type === "third_party") {
    return meta.tier === "4th-Party" ? "third_party_4" : "third_party_3";
  }
  return raw.node_type;
}

function getSubtitle(raw: GraphNodeData): string | null {
  const meta = raw.metadata || {};
  if (raw.node_type === "third_party") {
    const cat = typeof meta.category === "string" ? meta.category : null;
    const dom = typeof meta.domain === "string" ? meta.domain : null;
    return cat || dom;
  }
  if (raw.node_type === "asset") {
    const env = typeof meta.environment === "string" ? meta.environment : null;
    const cdn = typeof meta.cdn_waf === "string" ? meta.cdn_waf : "Direct / No WAF";
    return env ? `${env} · ${cdn}` : cdn;
  }
  if (raw.node_type === "api") {
    const proto = typeof meta.protocol === "string" ? meta.protocol : "API";
    const exp = typeof meta.exposure_level === "string" ? meta.exposure_level : "";
    return exp ? `${proto} · ${exp}` : proto;
  }
  if (raw.node_type === "vulnerability") {
    const verdict = typeof meta.ai_verdict === "string" ? meta.ai_verdict : null;
    const kev = meta.is_cisa_kev ? "CISA KEV" : null;
    return [kev, verdict].filter(Boolean).join(" · ") || null;
  }
  return null;
}

function AegisGraphNode({ data }: NodeProps<Node<CustomNodeData>>) {
  const {
    raw,
    isBreachOrigin,
    isInBlastRadius,
    isSelected,
    isConnectedNeighbor,
    isDimmed,
    connectionCount,
  } = data;
  const styleKey = resolveStyleKey(raw);
  const st = NODE_TYPE_STYLES[styleKey] || NODE_TYPE_STYLES.technology;
  const subtitle = getSubtitle(raw);

  return (
    <div
      style={{
        opacity: isDimmed ? 0.22 : 1,
        filter: isDimmed ? "saturate(0.45)" : "none",
      }}
      className={`group relative w-[308px] rounded-2xl border-[1.5px] px-4 py-3.5 transition-all duration-250 ${
        isBreachOrigin
          ? "breach-pulse border-2 border-[#FF4D2E] bg-[#FF4D2E] text-white shadow-[0_0_34px_rgba(255,77,46,0.72)] ring-2 ring-white/40"
          : isInBlastRadius
            ? "breach-pulse border-2 border-[#FF4D2E] bg-[#291335] text-white shadow-[0_0_26px_rgba(255,77,46,0.48)]"
            : isSelected
              ? "border-2 border-white bg-[#0038A8] text-white shadow-[0_0_32px_rgba(96,165,250,0.7)] ring-2 ring-white/80"
              : isConnectedNeighbor
                ? `border-2 border-[#38BDF8] ${st.bg} ${st.text} shadow-[0_0_22px_rgba(56,189,248,0.45)]`
                : `${st.border} ${st.bg} ${st.text} shadow-[0_10px_24px_rgba(2,10,34,0.48)] hover:border-white hover:shadow-[0_12px_28px_rgba(2,10,34,0.65)]`
      }`}
    >
      {/* Complete-Name Hover Tooltip (always shows full untruncated hostname/endpoint) */}
      <div
        role="tooltip"
        className="pointer-events-none absolute -top-2.5 left-1/2 z-50 w-max max-w-[380px] -translate-x-1/2 -translate-y-full rounded-xl border border-white/25 bg-[#020B24]/96 px-3.5 py-2.5 text-left text-white opacity-0 shadow-2xl backdrop-blur-md transition-opacity duration-150 group-hover:opacity-100"
      >
        <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#93C5FD]">
          {isBreachOrigin ? "BREACH ORIGIN" : st.tag}
          {raw.risk_score > 0 ? ` · RISK ${Math.round(raw.risk_score)}/100` : ""}
        </p>
        <p className="mt-0.5 break-all font-display text-[13px] font-semibold leading-snug text-white">
          {raw.label}
        </p>
        {subtitle && (
          <p className="mt-0.5 break-words font-mono text-[11px] text-[#CFE0FF]">
            {subtitle}
          </p>
        )}
      </div>

      <Handle
        type="target"
        position={Position.Left}
        className={`!h-3 !w-3 !border-2 !border-[#031338] ${
          isBreachOrigin || isInBlastRadius
            ? "!bg-[#FF4D2E]"
            : isSelected || isConnectedNeighbor
              ? "!bg-[#38BDF8]"
              : "!bg-[#93C5FD]"
        }`}
      />

      <div className="flex items-center justify-between gap-2">
        <span className="inline-flex items-center gap-1.5 font-mono text-[10.5px] font-semibold uppercase tracking-[0.10em]">
          <span
            className={`h-2.5 w-2.5 shrink-0 rounded-full ${
              isBreachOrigin ? "bg-white" : isInBlastRadius ? "bg-[#FF4D2E]" : st.dot
            }`}
          />
          {isBreachOrigin ? "BREACH ORIGIN" : st.tag}
        </span>

        <div className="flex items-center gap-1.5">
          {connectionCount > 0 && (
            <span className="rounded-full bg-white/15 px-2 py-0.5 font-mono text-[10.5px] font-medium text-[#E2ECFF] tabular-nums">
              {connectionCount}L
            </span>
          )}
          {raw.risk_score > 0 && (
            <span
              className={`rounded-full px-2 py-0.5 font-mono text-[10.5px] font-bold tabular-nums ${
                isBreachOrigin
                  ? "bg-white/25 text-white"
                  : raw.risk_score >= 70
                    ? "bg-[#FF4D2E]/35 text-[#FFD1C9]"
                    : "bg-white/18 text-white"
              }`}
            >
              {Math.round(raw.risk_score)}
            </span>
          )}
        </div>
      </div>

      <p
        title={raw.label}
        className="mt-1.5 truncate font-display text-[16px] font-semibold leading-snug tracking-[-0.015em]"
      >
        {raw.label}
      </p>

      {subtitle && (
        <p
          title={subtitle}
          className={`mt-1 truncate font-mono text-[12px] font-medium ${
            isBreachOrigin
              ? "text-white"
              : isInBlastRadius
                ? "text-[#FFD6CE]"
                : isSelected
                  ? "text-[#E2ECFF]"
                  : st.subtext
          }`}
        >
          {subtitle}
        </p>
      )}

      <Handle
        type="source"
        position={Position.Right}
        className={`!h-3 !w-3 !border-2 !border-[#031338] ${
          isBreachOrigin || isInBlastRadius
            ? "!bg-[#FF4D2E]"
            : isSelected || isConnectedNeighbor
              ? "!bg-[#38BDF8]"
              : "!bg-[#93C5FD]"
        }`}
      />
    </div>
  );
}

const NODE_TYPES = { aegis: AegisGraphNode };

/**
 * Curates ~20-26 high-signal readable nodes for Focused Risk & Supply-Chain View,
 * always preserving every node in an active breach simulation or selected node neighborhood.
 */
function selectFocusedNodes(
  graph: AttackGraphResponse,
  visibleTypes: Set<string>,
  blastNodeIds: Set<string>,
  selectedNodeId: string | null
): GraphNodeData[] {
  const byType = (type: string) =>
    graph.nodes.filter((n) => n.node_type === type && visibleTypes.has(type));

  const picked = new Map<string, GraphNodeData>();
  const addNode = (n: GraphNodeData) => picked.set(n.id, n);

  if (blastNodeIds.size > 0) {
    for (const n of graph.nodes) {
      if (blastNodeIds.has(n.id)) addNode(n);
    }
  }

  if (selectedNodeId) {
    const sel = graph.nodes.find((n) => n.id === selectedNodeId);
    if (sel) addNode(sel);
  }

  byType("organization").slice(0, 1).forEach(addNode);

  const allVendors = byType("third_party").sort((a, b) => b.risk_score - a.risk_score);
  allVendors
    .filter((v) => v.metadata?.tier === "4th-Party")
    .slice(0, 3)
    .forEach(addNode);
  allVendors
    .filter((v) => v.metadata?.tier !== "4th-Party")
    .slice(0, 5)
    .forEach(addNode);

  const assets = byType("asset").sort((a, b) => {
    const aBoost =
      (a.metadata?.is_exposed_non_prod ? 25 : 0) +
      (a.metadata?.is_shadow ? 15 : 0) +
      a.risk_score;
    const bBoost =
      (b.metadata?.is_exposed_non_prod ? 25 : 0) +
      (b.metadata?.is_shadow ? 15 : 0) +
      b.risk_score;
    return bBoost - aBoost;
  });
  assets.slice(0, 7).forEach(addNode);

  const pickedAssetIds = new Set(
    Array.from(picked.values())
      .filter((n) => n.node_type === "asset")
      .map((n) => n.id)
  );
  const connectedToPickedAsset = new Set<string>();
  for (const e of graph.edges) {
    if (pickedAssetIds.has(e.source)) connectedToPickedAsset.add(e.target);
    if (pickedAssetIds.has(e.target)) connectedToPickedAsset.add(e.source);
  }

  const apis = byType("api").sort((a, b) => {
    const aScore =
      (a.metadata?.is_shadow_api ? 40 : 0) +
      (connectedToPickedAsset.has(a.id) ? 20 : 0) +
      a.risk_score;
    const bScore =
      (b.metadata?.is_shadow_api ? 40 : 0) +
      (connectedToPickedAsset.has(b.id) ? 20 : 0) +
      b.risk_score;
    return bScore - aScore;
  });
  apis.slice(0, 5).forEach(addNode);

  const vulns = byType("vulnerability").sort((a, b) => {
    const aScore =
      (a.metadata?.ai_verdict === "Likely Exploitable" ? 45 : 0) +
      (a.metadata?.is_cisa_kev ? 30 : 0) +
      a.risk_score;
    const bScore =
      (b.metadata?.ai_verdict === "Likely Exploitable" ? 45 : 0) +
      (b.metadata?.is_cisa_kev ? 30 : 0) +
      b.risk_score;
    return bScore - aScore;
  });
  vulns.slice(0, 4).forEach(addNode);

  if (visibleTypes.has("technology")) {
    byType("technology")
      .sort((a, b) => {
        const aScore = (connectedToPickedAsset.has(a.id) ? 20 : 0) + a.risk_score;
        const bScore = (connectedToPickedAsset.has(b.id) ? 20 : 0) + b.risk_score;
        return bScore - aScore;
      })
      .slice(0, 4)
      .forEach(addNode);
  }

  return Array.from(picked.values());
}

export interface AttackGraphCanvasProps {
  graph: AttackGraphResponse;
  visibleTypes: Set<string>;
  viewMode: GraphViewMode;
  isolateBlast: boolean;
  simulation: BreachSimulationResponse | null;
  selectedNodeId: string | null;
  panelCollapsed: boolean;
  isFullscreen: boolean;
  dataSourceShortLabel?: string;
  onToggleFullscreen: () => void;
  onSelectNode: (node: GraphNodeData) => void;
  onSelectEdge: (edge: GraphEdgeData) => void;
  onClearSelection: () => void;
  onResetAll: () => void;
  onSwitchViewMode?: (mode: GraphViewMode) => void;
}

function AttackGraphCanvasInner({
  graph,
  visibleTypes,
  viewMode,
  isolateBlast,
  simulation,
  selectedNodeId,
  panelCollapsed,
  isFullscreen,
  dataSourceShortLabel,
  onToggleFullscreen,
  onSelectNode,
  onSelectEdge,
  onClearSelection,
  onResetAll,
  onSwitchViewMode,
}: AttackGraphCanvasProps) {
  const { zoomIn, zoomOut, fitView } = useReactFlow();
  const { zoom } = useViewport();
  const nodesInitialized = useNodesInitialized();

  const [showMinimap, setShowMinimap] = useState(true);
  const [showLegend, setShowLegend] = useState(true);

  // Auto-collapse minimap & legend on narrow mobile viewports so controls never collide
  useEffect(() => {
    if (typeof window !== "undefined" && window.innerWidth < 768) {
      setShowMinimap(false);
      setShowLegend(false);
    }
  }, []);

  const {
    flowNodes,
    flowEdges,
    blastFlowNodeIds,
    selectedFocusNodeIds,
    displayedCount,
  } = useMemo(() => {
    const blastNodeIds = new Set<string>(
      simulation ? simulation.blast_radius_nodes.map((n) => n.id) : []
    );
    const originId = simulation?.simulated_entry_node.id || null;

    let candidateNodes: GraphNodeData[];
    if (simulation && isolateBlast) {
      candidateNodes = graph.nodes.filter((n) => blastNodeIds.has(n.id));
    } else if (viewMode === "focused") {
      candidateNodes = selectFocusedNodes(graph, visibleTypes, blastNodeIds, selectedNodeId);
    } else {
      candidateNodes = graph.nodes.filter(
        (n) =>
          visibleTypes.has(n.node_type) ||
          blastNodeIds.has(n.id) ||
          n.id === selectedNodeId
      );
    }

    const allowedIds = new Set(candidateNodes.map((n) => n.id));

    // Compute visible edge degrees & direct neighborhood for selectedNodeId
    const visibleEdges = graph.edges.filter(
      (e) => allowedIds.has(e.source) && allowedIds.has(e.target)
    );
    const degreeByNode = new Map<string, number>();
    const selectedNeighborIds = new Set<string>();
    const selectedEdgeIds = new Set<string>();

    for (const e of visibleEdges) {
      degreeByNode.set(e.source, (degreeByNode.get(e.source) || 0) + 1);
      degreeByNode.set(e.target, (degreeByNode.get(e.target) || 0) + 1);
      if (selectedNodeId && (e.source === selectedNodeId || e.target === selectedNodeId)) {
        selectedEdgeIds.add(e.id);
        if (e.source !== selectedNodeId) selectedNeighborIds.add(e.source);
        if (e.target !== selectedNodeId) selectedNeighborIds.add(e.target);
      }
    }

    const blastEdgePairs = new Set<string>();
    if (simulation) {
      for (const e of simulation.blast_radius_edges) {
        blastEdgePairs.add(`${e.source}::${e.target}`);
        blastEdgePairs.add(`${e.target}::${e.source}`);
      }
    }

    const hasSelectionFocus = !simulation && Boolean(selectedNodeId && allowedIds.has(selectedNodeId));

    // 5-Column Left-to-Right Architectural Layers with generous horizontal & vertical spacing
    const columns: Record<number, GraphNodeData[]> = { 0: [], 1: [], 2: [], 3: [], 4: [] };
    for (const node of candidateNodes) {
      if (node.node_type === "third_party") {
        if (node.metadata?.tier === "4th-Party") columns[0].push(node);
        else columns[1].push(node);
      } else if (node.node_type === "organization" || node.node_type === "asset") {
        columns[2].push(node);
      } else if (node.node_type === "api" || node.node_type === "technology") {
        columns[3].push(node);
      } else {
        columns[4].push(node);
      }
    }

    const rankInCol = (n: GraphNodeData) =>
      (originId === n.id ? 2000 : 0) +
      (blastNodeIds.has(n.id) ? 500 : 0) +
      n.risk_score;

    columns[0].sort((a, b) => rankInCol(b) - rankInCol(a));
    columns[1].sort((a, b) => rankInCol(b) - rankInCol(a));
    columns[2].sort((a, b) => {
      if (a.node_type === "organization" && !simulation) return -1;
      if (b.node_type === "organization" && !simulation) return 1;
      return rankInCol(b) - rankInCol(a);
    });
    columns[3].sort((a, b) => {
      if (a.node_type !== b.node_type && !simulation) {
        return a.node_type === "api" ? -1 : 1;
      }
      return rankInCol(b) - rankInCol(a);
    });
    columns[4].sort((a, b) => rankInCol(b) - rankInCol(a));

    // Wide spacing between columns (430–450px) & rows (132–146px) to guarantee ZERO overlap
    const colX = [48, 478, 918, 1368, 1808];
    const rowStep = viewMode === "focused" || isolateBlast ? 146 : 132;

    const maxColLen = Math.max(
      1,
      columns[0].length,
      columns[1].length,
      columns[2].length,
      columns[3].length,
      columns[4].length
    );
    const canvasMidY = (maxColLen * rowStep) / 2;

    const nodesOut: Node<CustomNodeData>[] = [];
    for (let col = 0; col <= 4; col++) {
      const list = columns[col];
      const totalHeight = list.length * rowStep;
      const startY = Math.max(64, canvasMidY - totalHeight / 2);
      list.forEach((n, idx) => {
        const inBlast = blastNodeIds.has(n.id);
        const isOrigin = originId === n.id;
        const isSel = selectedNodeId === n.id;
        const isNeighbor = hasSelectionFocus && selectedNeighborIds.has(n.id);

        const isDimmed = simulation
          ? !inBlast
          : hasSelectionFocus
            ? !isSel && !isNeighbor
            : false;

        nodesOut.push({
          id: n.id,
          type: "aegis",
          position: { x: colX[col], y: startY + idx * rowStep },
          width: 308,
          height: 104,
          zIndex: isOrigin ? 40 : isSel ? 35 : inBlast || isNeighbor ? 25 : 5,
          data: {
            raw: n,
            isBreachOrigin: isOrigin,
            isInBlastRadius: inBlast,
            isSelected: isSel,
            isConnectedNeighbor: isNeighbor,
            isDimmed,
            connectionCount: degreeByNode.get(n.id) || 0,
          },
        });
      });
    }

    const edgesOut: Edge[] = [];
    const seenEdgeIds = new Set<string>();

    for (const e of visibleEdges) {
      if (seenEdgeIds.has(e.id)) continue;
      seenEdgeIds.add(e.id);

      const isBlastEdge =
        Boolean(simulation) && blastEdgePairs.has(`${e.source}::${e.target}`);
      if (simulation && isolateBlast && !isBlastEdge) continue;

      const isSelectedEdge = hasSelectionFocus && selectedEdgeIds.has(e.id);
      const isDimmed = simulation
        ? !isBlastEdge
        : hasSelectionFocus
          ? !isSelectedEdge
          : false;

      const flipSupplyVisual =
        e.relationship === "HOSTS_SCRIPT" ||
        e.relationship === "DEPENDS_ON" ||
        e.relationship === "ROUTES_VIA";
      const visualSource = flipSupplyVisual ? e.target : e.source;
      const visualTarget = flipSupplyVisual ? e.source : e.target;

      const strokeColor = isBlastEdge
        ? "#FF4D2E"
        : isSelectedEdge
          ? "#38BDF8"
          : "rgba(186, 214, 255, 0.42)";

      edgesOut.push({
        id: e.id,
        type: "default",
        source: visualSource,
        target: visualTarget,
        animated: isBlastEdge || isSelectedEdge,
        className: isBlastEdge ? "breach-edge" : undefined,
        zIndex: isBlastEdge ? 30 : isSelectedEdge ? 20 : 1,
        label: isBlastEdge || isSelectedEdge ? e.relationship : undefined,
        labelStyle: {
          fill: "#FFFFFF",
          fontSize: 10,
          fontFamily: "JetBrains Mono, monospace",
          fontWeight: 600,
          letterSpacing: "0.05em",
        },
        labelBgStyle: {
          fill: isBlastEdge ? "#FF4D2E" : "#0038A8",
          fillOpacity: 0.96,
        },
        labelBgPadding: [7, 3],
        labelBgBorderRadius: 99,
        style: {
          stroke: strokeColor,
          strokeWidth: isBlastEdge ? 3 : isSelectedEdge ? 2.6 : 1.45,
          strokeDasharray: isBlastEdge ? "6 4" : undefined,
          opacity: isDimmed ? 0.2 : 1,
        },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isBlastEdge
            ? "#FF4D2E"
            : isSelectedEdge
              ? "#38BDF8"
              : "rgba(186, 214, 255, 0.65)",
          width: isBlastEdge || isSelectedEdge ? 18 : 14,
          height: isBlastEdge || isSelectedEdge ? 18 : 14,
        },
        data: { raw: e },
      });
    }

    const focusIds = hasSelectionFocus && selectedNodeId
      ? [selectedNodeId, ...Array.from(selectedNeighborIds)]
      : [];

    return {
      flowNodes: nodesOut,
      flowEdges: edgesOut,
      blastFlowNodeIds: Array.from(blastNodeIds),
      selectedFocusNodeIds: focusIds,
      displayedCount: nodesOut.length,
    };
  }, [graph, visibleTypes, viewMode, isolateBlast, simulation, selectedNodeId]);

  const runAutoFit = useCallback(
    (duration = 320) => {
      if (simulation && blastFlowNodeIds.length > 0) {
        void fitView({
          nodes: blastFlowNodeIds.map((id) => ({ id })),
          padding: isFullscreen ? 0.14 : 0.18,
          duration,
          maxZoom: isFullscreen ? 1.45 : 1.3,
        });
      } else {
        void fitView({
          padding: isFullscreen ? 0.09 : 0.11,
          duration,
          maxZoom: isFullscreen ? 1.4 : 1.22,
        });
      }
    },
    [simulation, blastFlowNodeIds, isFullscreen, fitView]
  );

  // Smooth auto-fit on initial measurement, view transitions, panel collapse, or fullscreen toggle
  useEffect(() => {
    if (flowNodes.length === 0) return;
    let rafId = 0;
    const timer = window.setTimeout(() => {
      rafId = window.requestAnimationFrame(() => {
        runAutoFit(340);
      });
    }, 100);

    return () => {
      window.clearTimeout(timer);
      if (rafId) window.cancelAnimationFrame(rafId);
    };
  }, [
    nodesInitialized,
    flowNodes.length,
    simulation,
    blastFlowNodeIds,
    viewMode,
    isolateBlast,
    panelCollapsed,
    isFullscreen,
    runAutoFit,
  ]);

  // Re-center graph smoothly on window resize or mobile orientation change
  useEffect(() => {
    let resizeTimer: number | null = null;
    const handleResize = () => {
      if (resizeTimer) window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        void fitView({
          padding: 0.16,
          duration: 240,
          maxZoom: isFullscreen ? 1.4 : 1.22,
        });
      }, 150);
    };
    window.addEventListener("resize", handleResize);
    window.addEventListener("orientationchange", handleResize);
    return () => {
      if (resizeTimer) window.clearTimeout(resizeTimer);
      window.removeEventListener("resize", handleResize);
      window.removeEventListener("orientationchange", handleResize);
    };
  }, [fitView, isFullscreen]);

  return (
    <div
      className={`cobalt-graph-canvas relative w-full overflow-hidden border border-white/15 transition-all duration-300 ${
        isFullscreen
          ? "h-full rounded-none border-0"
          : "h-[440px] rounded-2xl sm:h-[520px] lg:h-[660px]"
      }`}
    >
      <ReactFlow
        nodes={flowNodes}
        edges={flowEdges}
        nodeTypes={NODE_TYPES}
        fitView
        fitViewOptions={{ padding: 0.16, maxZoom: 1.22 }}
        onInit={(instance) => {
          window.requestAnimationFrame(() => {
            void instance.fitView({ padding: 0.16, duration: 280, maxZoom: 1.22 });
          });
        }}
        minZoom={0.14}
        maxZoom={2.2}
        panOnDrag
        zoomOnScroll
        style={{ background: "transparent" }}
        onPaneClick={onClearSelection}
        onNodeClick={(_evt, node) => {
          const raw = (node.data as CustomNodeData)?.raw;
          if (raw) onSelectNode(raw);
        }}
        onEdgeClick={(_evt, edge) => {
          const raw = (edge.data as { raw?: GraphEdgeData })?.raw;
          if (raw) onSelectEdge(raw);
        }}
        proOptions={{ hideAttribution: true }}
      >
        <Background
          variant={BackgroundVariant.Dots}
          color="rgba(184, 204, 240, 0.20)"
          gap={26}
          size={1.2}
        />

        {showMinimap && (
          <MiniMap
            position="bottom-right"
            className="hidden md:block"
            pannable
            zoomable
            maskColor="rgba(3, 19, 56, 0.72)"
            style={{
              backgroundColor: "rgba(5, 22, 66, 0.94)",
              border: "1px solid rgba(255, 255, 255, 0.18)",
              borderRadius: 12,
            }}
            nodeColor={(n) => {
              const d = n.data as CustomNodeData | undefined;
              if (d?.isBreachOrigin || d?.isInBlastRadius) return "#FF4D2E";
              if (d?.isSelected) return "#FFFFFF";
              if (d?.isConnectedNeighbor) return "#38BDF8";
              if (d?.isDimmed) return "rgba(184, 204, 240, 0.25)";
              if (d?.raw?.node_type === "third_party" && d.raw.metadata?.tier === "4th-Party") {
                return "#F59E0B";
              }
              if (d?.raw?.node_type === "third_party") return "#38BDF8";
              if (d?.raw?.node_type === "asset") return "#60A5FA";
              if (d?.raw?.node_type === "vulnerability") return "#FF4D2E";
              return "#B8CCF0";
            }}
          />
        )}
      </ReactFlow>

      {/* Top-Left Clear Color Legend (Collapsible for Projector Clarity) */}
      {showLegend && (
        <div className="absolute left-3 top-14 z-10 flex max-w-[calc(100%-24px)] flex-wrap items-center gap-x-3 gap-y-1.5 rounded-2xl border border-white/18 bg-[#051847]/92 px-3.5 py-2 font-mono text-[10px] font-medium text-[#E2ECFF] shadow-lg backdrop-blur-md sm:left-4 sm:top-4 sm:max-w-[calc(100%-260px)] sm:gap-x-4 sm:px-4 sm:text-[11px]">
          {LEGEND_ITEMS.map((item) => (
            <span key={item.label} className="inline-flex items-center gap-1.5 whitespace-nowrap">
              <span
                className="h-2.5 w-2.5 shrink-0 rounded-full"
                style={{ backgroundColor: item.color }}
              />
              <span>{item.label}</span>
            </span>
          ))}
        </div>
      )}

      {/* Top-Right Status Pill + Fullscreen Quick View Toggle */}
      <div className="absolute right-4 top-4 z-10 flex flex-wrap items-center justify-end gap-2">
        {isFullscreen && dataSourceShortLabel && (
          <div className="pointer-events-none flex h-9 items-center rounded-full border border-amber-300/40 bg-[#051847]/92 px-3 font-mono text-[10px] font-semibold uppercase tracking-wider text-amber-200 backdrop-blur-md">
            {dataSourceShortLabel} · ESC TO EXIT
          </div>
        )}
        {isFullscreen && onSwitchViewMode && (
          <div className="inline-flex h-9 items-center rounded-full border border-white/20 bg-[#051847]/92 p-0.5 backdrop-blur-md">
            <button
              type="button"
              onClick={() => onSwitchViewMode("focused")}
              className={`h-8 rounded-full px-3 text-xs font-medium transition-all duration-200 ${
                viewMode === "focused"
                  ? "bg-[#0038A8] text-white"
                  : "text-[#CFE0FF] hover:text-white"
              }`}
            >
              Focused
            </button>
            <button
              type="button"
              onClick={() => onSwitchViewMode("full")}
              className={`h-8 rounded-full px-3 text-xs font-medium transition-all duration-200 ${
                viewMode === "full"
                  ? "bg-[#0038A8] text-white"
                  : "text-[#CFE0FF] hover:text-white"
              }`}
            >
              Full ({graph.stats.total_nodes})
            </button>
          </div>
        )}

        <div className="pointer-events-none flex h-9 items-center gap-2 rounded-full border border-white/18 bg-[#051847]/92 px-3.5 font-mono text-[11px] font-medium uppercase tracking-wider text-[#E2ECFF] backdrop-blur-md">
          <span
            className={`h-2 w-2 rounded-full ${
              simulation
                ? "animate-pulse bg-[#FF4D2E]"
                : selectedFocusNodeIds.length > 0
                  ? "bg-[#38BDF8]"
                  : "bg-[#60A5FA]"
            }`}
          />
          <span>
            {simulation
              ? `BLAST: ${blastFlowNodeIds.length} NODES`
              : selectedFocusNodeIds.length > 0
                ? `FOCUS: ${selectedFocusNodeIds.length} LINKED`
                : `${viewMode === "focused" ? "FOCUSED" : "FULL"} · ${displayedCount} NODES`}
          </span>
        </div>
      </div>

      {/* Bottom-Left Unified Zoom, Pan, Fit, Reset, Legend, Minimap & Fullscreen Dock */}
      <div className="absolute bottom-3 left-3 right-3 z-10 flex flex-wrap items-center gap-1 rounded-2xl border border-white/20 bg-[#051847]/94 p-1 text-white shadow-xl backdrop-blur-md sm:bottom-4 sm:left-4 sm:right-auto sm:rounded-full">
        <button
          type="button"
          onClick={() => void zoomIn({ duration: 240 })}
          title="Zoom in"
          aria-label="Zoom in"
          className="inline-flex h-9 w-9 min-h-[36px] min-w-[36px] items-center justify-center rounded-full text-[#CFE0FF] transition-colors duration-200 hover:bg-white/15 hover:text-white sm:h-8 sm:w-8"
        >
          <Plus className="h-4 w-4" />
        </button>

        <span className="min-w-[38px] text-center font-mono text-[11px] font-semibold text-white/90 tabular-nums">
          {Number.isFinite(zoom) ? `${Math.round(zoom * 100)}%` : "100%"}
        </span>

        <button
          type="button"
          onClick={() => void zoomOut({ duration: 240 })}
          title="Zoom out"
          aria-label="Zoom out"
          className="inline-flex h-9 w-9 min-h-[36px] min-w-[36px] items-center justify-center rounded-full text-[#CFE0FF] transition-colors duration-200 hover:bg-white/15 hover:text-white sm:h-8 sm:w-8"
        >
          <Minus className="h-4 w-4" />
        </button>

        <span className="mx-0.5 h-4 w-px bg-white/15" />

        <button
          type="button"
          onClick={() => runAutoFit(360)}
          title="Fit graph to view"
          aria-label="Fit graph to view"
          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-full px-2.5 text-xs font-medium text-[#E2ECFF] transition-colors duration-200 hover:bg-white/15 hover:text-white sm:h-8 sm:px-3"
        >
          <Scan className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Fit View</span>
        </button>

        <button
          type="button"
          onClick={() => {
            onResetAll();
            window.setTimeout(() => {
              void fitView({
                padding: isFullscreen ? 0.1 : 0.16,
                duration: 320,
                maxZoom: isFullscreen ? 1.4 : 1.22,
              });
            }, 80);
          }}
          title="Reset selection, simulation, and viewport"
          aria-label="Reset graph view and simulation"
          className="inline-flex min-h-[36px] items-center gap-1.5 rounded-full px-2.5 text-xs font-medium text-[#E2ECFF] transition-colors duration-200 hover:bg-white/15 hover:text-white sm:h-8 sm:px-3"
        >
          <RotateCcw className="h-3.5 w-3.5" />
          <span className="hidden sm:inline">Reset</span>
        </button>

        <span className="mx-0.5 h-4 w-px bg-white/15" />

        <button
          type="button"
          aria-pressed={showLegend}
          onClick={() => setShowLegend((v) => !v)}
          title={showLegend ? "Hide color legend" : "Show color legend"}
          aria-label={showLegend ? "Hide color legend" : "Show color legend"}
          className={`inline-flex min-h-[36px] items-center gap-1.5 rounded-full px-2.5 text-xs font-medium transition-colors duration-200 sm:h-8 sm:px-3 ${
            showLegend
              ? "bg-white/15 text-white"
              : "text-[#B8CCF0] hover:bg-white/12 hover:text-white"
          }`}
        >
          {showLegend ? <Eye className="h-3.5 w-3.5" /> : <EyeOff className="h-3.5 w-3.5" />}
          <span className="hidden md:inline">Legend</span>
        </button>

        <button
          type="button"
          aria-pressed={showMinimap}
          onClick={() => setShowMinimap((v) => !v)}
          title={showMinimap ? "Hide minimap" : "Show minimap"}
          aria-label={showMinimap ? "Hide minimap" : "Show minimap"}
          className={`hidden min-h-[36px] items-center gap-1.5 rounded-full px-2.5 text-xs font-medium transition-colors duration-200 md:inline-flex sm:h-8 sm:px-3 ${
            showMinimap
              ? "bg-white/15 text-white"
              : "text-[#B8CCF0] hover:bg-white/12 hover:text-white"
          }`}
        >
          <MapIcon className="h-3.5 w-3.5" />
          <span className="hidden md:inline">Minimap</span>
        </button>

        <button
          type="button"
          aria-pressed={isFullscreen}
          onClick={onToggleFullscreen}
          title={isFullscreen ? "Exit fullscreen presentation mode (Esc)" : "Enter fullscreen presentation mode"}
          aria-label={isFullscreen ? "Exit fullscreen presentation mode" : "Enter fullscreen presentation mode"}
          className={`ml-auto inline-flex min-h-[36px] items-center gap-1.5 rounded-full px-3 text-xs font-semibold transition-colors duration-200 sm:ml-0 sm:h-8 ${
            isFullscreen
              ? "bg-[#FF4D2E] text-white hover:bg-[#E03D20]"
              : "bg-[#0038A8] text-white hover:bg-[#1D4ED8]"
          }`}
        >
          {isFullscreen ? (
            <>
              <Minimize2 className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Exit Fullscreen</span>
            </>
          ) : (
            <>
              <Maximize2 className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Fullscreen</span>
            </>
          )}
        </button>
      </div>
    </div>
  );
}

export function AttackGraphCanvas(props: AttackGraphCanvasProps) {
  const wrapperRef = useRef<HTMLDivElement>(null);

  return (
    <div
      ref={wrapperRef}
      className={
        props.isFullscreen
          ? "fixed inset-0 z-50 h-screen w-screen bg-[#031338]"
          : "w-full"
      }
    >
      <ReactFlowProvider>
        <AttackGraphCanvasInner {...props} />
      </ReactFlowProvider>
    </div>
  );
}
