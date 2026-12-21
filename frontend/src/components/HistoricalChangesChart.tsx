"use client";

import React, { useMemo, useState } from "react";
import { GitBranch, TrendingUp, Minus } from "lucide-react";
import type { ScanRecord } from "@/types/aegis";
import { type DataSourceInfo, formatShortDateTime, normalizeZero } from "@/lib/formatters";

interface HistoricalChangesChartProps {
  scans: ScanRecord[];
  dataSource?: DataSourceInfo;
  loading?: boolean;
  isScanning?: boolean;
  onRunNextScan?: () => void;
}

type HistoryMetric = "assets" | "apis" | "exposure";

interface ScanPoint {
  id: string;
  label: string;
  timestamp: string;
  mode: string;
  totalAssets: number;
  shadowAssets: number;
  exposedNonProd: number;
  totalApis: number;
  shadowApis: number;
  vendors: number;
  driftEvents: number;
}

function readNum(summary: Record<string, unknown> | undefined, key: string): number {
  const val = summary?.[key];
  return typeof val === "number" && Number.isFinite(val) ? val : 0;
}

export function HistoricalChangesChart({
  scans,
  dataSource,
  loading = false,
  isScanning = false,
  onRunNextScan,
}: HistoricalChangesChartProps) {
  const [metric, setMetric] = useState<HistoryMetric>("assets");
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const isDemo = dataSource?.kind === "synthetic_demo";
  const isLive = dataSource?.kind === "live_passive";

  // Strictly use ONLY stored completed scan/snapshot records ordered oldest -> newest (capped at last 10)
  const points = useMemo<ScanPoint[]>(() => {
    const completed = scans
      .filter((s) => s.status === "completed" && s.summary_json)
      .sort((a, b) => new Date(a.started_at).getTime() - new Date(b.started_at).getTime())
      .slice(-10);

    return completed.map((s, idx) => {
      const pointIsDemo = s.mode === "snapshot_replay" || isDemo;
      return {
        id: s.id,
        label: pointIsDemo ? `Snapshot #${idx + 1}` : `Scan #${idx + 1}`,
        timestamp: formatShortDateTime(s.completed_at || s.started_at),
        mode: s.mode,
        totalAssets: readNum(s.summary_json, "total_assets_discovered"),
        shadowAssets: readNum(s.summary_json, "shadow_assets_detected"),
        exposedNonProd: readNum(s.summary_json, "exposed_non_prod_count"),
        totalApis: readNum(s.summary_json, "total_apis_discovered"),
        shadowApis: readNum(s.summary_json, "shadow_apis_detected"),
        vendors: readNum(s.summary_json, "third_party_vendors_count"),
        driftEvents: readNum(s.summary_json, "drift_events_detected"),
      };
    });
  }, [scans, isDemo]);

  const seriesConfig = useMemo(() => {
    if (metric === "apis") {
      return {
        primaryLabel: "Total APIs",
        secondaryLabel: "Shadow APIs",
        getPrimary: (p: ScanPoint) => p.totalApis,
        getSecondary: (p: ScanPoint) => p.shadowApis,
      };
    }
    if (metric === "exposure") {
      return {
        primaryLabel: "3rd/4th-Party Vendors",
        secondaryLabel: "Exposed Non-Prod",
        getPrimary: (p: ScanPoint) => p.vendors,
        getSecondary: (p: ScanPoint) => p.exposedNonProd,
      };
    }
    return {
      primaryLabel: "Total Assets",
      secondaryLabel: "Shadow Assets",
      getPrimary: (p: ScanPoint) => p.totalAssets,
      getSecondary: (p: ScanPoint) => p.shadowAssets,
    };
  }, [metric]);

  const hasHistory = points.length >= 2;
  const firstPoint = points[0] || null;
  const latestPoint = points[points.length - 1] || null;
  const activePoint =
    hoveredIdx !== null && points[hoveredIdx] ? points[hoveredIdx] : latestPoint;

  const primaryDelta =
    hasHistory && firstPoint && latestPoint
      ? normalizeZero(seriesConfig.getPrimary(latestPoint) - seriesConfig.getPrimary(firstPoint))
      : 0;
  const secondaryDelta =
    hasHistory && firstPoint && latestPoint
      ? normalizeZero(seriesConfig.getSecondary(latestPoint) - seriesConfig.getSecondary(firstPoint))
      : 0;

  // Chart SVG dimensions
  const width = 560;
  const height = 180;
  const padL = 36;
  const padR = 32;
  const padT = 18;
  const padB = 28;
  const innerW = width - padL - padR;
  const innerH = height - padT - padB;

  const chartData = useMemo(() => {
    if (!hasHistory) return null;
    const allVals = points.flatMap((p) => [
      seriesConfig.getPrimary(p),
      seriesConfig.getSecondary(p),
    ]);
    const maxRaw = Math.max(...allVals, 1);
    const yMax = Math.ceil(maxRaw * 1.18);

    const coords = points.map((p, idx) => {
      const x =
        points.length === 1
          ? padL + innerW / 2
          : padL + (idx / (points.length - 1)) * innerW;
      const pVal = seriesConfig.getPrimary(p);
      const sVal = seriesConfig.getSecondary(p);
      const yPrimary = padT + innerH - (pVal / yMax) * innerH;
      const ySecondary = padT + innerH - (sVal / yMax) * innerH;
      return { x, yPrimary, ySecondary, pVal, sVal, point: p };
    });

    const primaryPath = coords
      .map((c, i) => `${i === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.yPrimary.toFixed(1)}`)
      .join(" ");
    const secondaryPath = coords
      .map((c, i) => `${i === 0 ? "M" : "L"} ${c.x.toFixed(1)} ${c.ySecondary.toFixed(1)}`)
      .join(" ");
    const areaPath =
      `${primaryPath} L ${coords[coords.length - 1].x.toFixed(1)} ${(padT + innerH).toFixed(1)} ` +
      `L ${coords[0].x.toFixed(1)} ${(padT + innerH).toFixed(1)} Z`;

    const yTicks = [0, Math.round(yMax / 2), yMax];
    return { coords, primaryPath, secondaryPath, areaPath, yMax, yTicks };
  }, [hasHistory, points, seriesConfig, innerW, innerH]);

  return (
    <div className="flex h-full min-w-0 flex-col justify-between overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.09)] bg-white p-4 shadow-[0_1px_2px_rgba(10,22,40,0.04)] sm:p-5">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[rgba(10,22,40,0.08)] pb-3.5">
        <div className="min-w-0">
          <p className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-[#3B4C66]">
            HISTORICAL CHANGES · {points.length}{" "}
            {isDemo
              ? `DEMO SNAPSHOT${points.length === 1 ? "" : "S"}`
              : isLive
                ? `LIVE SCAN${points.length === 1 ? "" : "S"}`
                : `OBSERVED SCAN${points.length === 1 ? "" : "S"}`}
          </p>
          <h2 className="mt-0.5 font-display text-base font-semibold text-[#0A1628]">
            Attack Surface Trajectory
          </h2>
        </div>

        <div
          role="group"
          aria-label="Historical metric series"
          className="inline-flex max-w-full flex-wrap items-center gap-0.5 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-0.5 sm:rounded-full"
        >
          {[
            { id: "assets" as const, label: "Assets" },
            { id: "apis" as const, label: "APIs" },
            { id: "exposure" as const, label: "Supply & Non-Prod" },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              aria-pressed={metric === tab.id}
              onClick={() => setMetric(tab.id)}
              className={`h-7 whitespace-nowrap rounded-full px-2.5 text-[11px] font-medium transition-all duration-200 ${
                metric === tab.id
                  ? "bg-white text-[#0038A8] shadow-sm"
                  : "text-[#3B4C66] hover:text-[#0A1628]"
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Body */}
      {loading ? (
        <div className="my-6 h-44 animate-pulse rounded-xl bg-[#F7F9FC]" />
      ) : !hasHistory ? (
        <div className="flex flex-1 flex-col items-center justify-center py-8 text-center">
          <div className="flex h-10 w-10 items-center justify-center rounded-full bg-[#F7F9FC] text-[#0038A8]">
            <TrendingUp className="h-5 w-5" />
          </div>
          <p className="mt-3 text-sm font-semibold text-[#0A1628]">
            {points.length === 0
              ? "No completed scan history yet"
              : "1 baseline scan recorded — awaiting second scan"}
          </p>
          <p className="mt-1 max-w-md text-xs leading-relaxed text-[#3B4C66]">
            {points.length === 0
              ? "Run an initial passive discovery scan to establish your organization's baseline."
              : `Baseline recorded on ${points[0].timestamp} (${points[0].totalAssets} assets, ${points[0].shadowAssets} shadow). ${
                  isDemo
                    ? "Run a Day-2 snapshot to compare synthetic demo deltas."
                    : "Run another passive scan to compare observed deltas."
                }`}
          </p>
          {onRunNextScan && (
            <button
              type="button"
              disabled={isScanning}
              onClick={onRunNextScan}
              className="mt-4 inline-flex h-9 items-center gap-1.5 rounded-full bg-[#0038A8] px-4 text-xs font-semibold text-white transition-all duration-200 hover:bg-[#002884] disabled:opacity-50"
            >
              <GitBranch className="h-3.5 w-3.5" />
              Run Comparison Scan
            </button>
          )}
        </div>
      ) : chartData && activePoint ? (
        <div className="mt-3 flex flex-1 flex-col justify-between">
          {/* Interactive Point Readout Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl bg-[#F7F9FC] px-3 py-2 text-xs">
            <div className="flex flex-wrap items-center gap-4 font-mono tabular-nums">
              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#0038A8]" />
                <span className="text-[#3B4C66]">{seriesConfig.primaryLabel}:</span>
                <strong className="text-[#0A1628]">{seriesConfig.getPrimary(activePoint)}</strong>
                <span
                  className={`text-[10px] font-semibold ${
                    primaryDelta > 0
                      ? "text-[#D9381E]"
                      : primaryDelta < 0
                        ? "text-[#0038A8]"
                        : "text-[#3B4C66]"
                  }`}
                >
                  ({primaryDelta > 0 ? `+${primaryDelta}` : primaryDelta})
                </span>
              </span>

              <span className="inline-flex items-center gap-1.5">
                <span className="h-2 w-2 rounded-full bg-[#FF4D2E]" />
                <span className="text-[#3B4C66]">{seriesConfig.secondaryLabel}:</span>
                <strong className="text-[#0A1628]">{seriesConfig.getSecondary(activePoint)}</strong>
                <span
                  className={`text-[10px] font-semibold ${
                    secondaryDelta > 0 ? "text-[#D9381E]" : "text-[#3B4C66]"
                  }`}
                >
                  ({secondaryDelta > 0 ? `+${secondaryDelta}` : secondaryDelta})
                </span>
              </span>
            </div>

            <span className="font-mono text-[10px] uppercase text-[#3B4C66]">
              {activePoint.label} · {activePoint.timestamp}
            </span>
          </div>

          {/* Crisp SVG Chart */}
          <div className="mt-3 w-full">
            <svg
              viewBox={`0 0 ${width} ${height}`}
              className="h-[176px] w-full overflow-hidden"
              role="img"
              aria-label="Historical changes across completed scans"
            >
              <defs>
                <linearGradient id="histCobaltFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#0038A8" stopOpacity="0.14" />
                  <stop offset="100%" stopColor="#0038A8" stopOpacity="0.01" />
                </linearGradient>
              </defs>

              {/* Horizontal Gridlines & Y Labels */}
              {chartData.yTicks.map((tick) => {
                const y = padT + innerH - (tick / chartData.yMax) * innerH;
                return (
                  <g key={tick}>
                    <line
                      x1={padL}
                      y1={y}
                      x2={width - padR}
                      y2={y}
                      stroke="rgba(10, 22, 40, 0.08)"
                      strokeDasharray={tick === 0 ? undefined : "3 4"}
                    />
                    <text
                      x={padL - 8}
                      y={y + 3.5}
                      textAnchor="end"
                      fill="#3B4C66"
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {tick}
                    </text>
                  </g>
                );
              })}

              {/* Primary Area & Line (Cobalt) */}
              <path d={chartData.areaPath} fill="url(#histCobaltFill)" />
              <path
                d={chartData.primaryPath}
                fill="none"
                stroke="#0038A8"
                strokeWidth="2.25"
                strokeLinecap="round"
                strokeLinejoin="round"
              />

              {/* Secondary Line (Coral) */}
              <path
                d={chartData.secondaryPath}
                fill="none"
                stroke="#FF4D2E"
                strokeWidth="2"
                strokeDasharray="5 3"
                strokeLinecap="round"
                strokeLinejoin="round"
              />

              {/* Interactive Scan Data Points */}
              {chartData.coords.map((c, idx) => {
                const isSelected =
                  hoveredIdx === idx || (hoveredIdx === null && idx === chartData.coords.length - 1);
                return (
                  <g
                    key={c.point.id}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredIdx(idx)}
                    onMouseLeave={() => setHoveredIdx(null)}
                  >
                    {/* Invisible vertical hit band */}
                    <rect
                      x={c.x - 24}
                      y={padT}
                      width={48}
                      height={innerH + padB}
                      fill="transparent"
                    />
                    {isSelected && (
                      <line
                        x1={c.x}
                        y1={padT}
                        x2={c.x}
                        y2={padT + innerH}
                        stroke="rgba(0, 56, 168, 0.25)"
                        strokeDasharray="2 3"
                      />
                    )}
                    <circle
                      cx={c.x}
                      cy={c.yPrimary}
                      r={isSelected ? 5 : 3.5}
                      fill="#0038A8"
                      stroke="#FFFFFF"
                      strokeWidth="2"
                    />
                    <circle
                      cx={c.x}
                      cy={c.ySecondary}
                      r={isSelected ? 5 : 3.5}
                      fill="#FF4D2E"
                      stroke="#FFFFFF"
                      strokeWidth="2"
                    />
                    <text
                      x={c.x}
                      y={height - 6}
                      textAnchor="middle"
                      fill={isSelected ? "#0A1628" : "#3B4C66"}
                      fontWeight={isSelected ? 600 : 400}
                      fontSize="10"
                      fontFamily="JetBrains Mono, monospace"
                    >
                      {c.point.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>
      ) : null}

      {/* Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[rgba(10,22,40,0.08)] pt-3 font-mono text-[10px] uppercase tracking-wider text-[#3B4C66]">
        <span>
          {hasHistory
            ? isDemo
              ? `DELTA ACROSS ${points.length} DEMO SNAPSHOT${points.length === 1 ? "" : "S"} (NO INTERPOLATION)`
              : isLive
                ? `DELTA ACROSS ${points.length} LIVE SCAN${points.length === 1 ? "" : "S"} (NO INTERPOLATION)`
                : `DELTA ACROSS ${points.length} RECORDED SCAN${points.length === 1 ? "" : "S"} (NO INTERPOLATION)`
            : "AWAITING MULTI-SCAN HISTORY"}
        </span>
        {hasHistory && (
          <span className="inline-flex items-center gap-1 text-[#0A1628]">
            <Minus className="h-3 w-3 text-[#0038A8]" />
            {latestPoint?.driftEvents ?? 0} DRIFT EVENTS IN LATEST
          </span>
        )}
      </div>
    </div>
  );
}
