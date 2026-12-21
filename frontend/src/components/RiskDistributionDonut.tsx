"use client";

import React, { useMemo, useState } from "react";
import Link from "next/link";
import { ArrowRight } from "lucide-react";
import { formatPercent } from "@/lib/formatters";

interface RiskDistributionDonutProps {
  tierCounts: Record<string, number> | null;
  vulnCounts?: {
    exploitable: number;
    manualReview: number;
    wafMitigated: number;
    falsePositive: number;
  } | null;
  loading?: boolean;
}

type DonutView = "brisc" | "cve_verdicts";

interface DonutSegment {
  key: string;
  label: string;
  count: number;
  color: string;
  bgClass: string;
  textClass: string;
  href: string;
}

export function RiskDistributionDonut({
  tierCounts,
  vulnCounts,
  loading = false,
}: RiskDistributionDonutProps) {
  const [view, setView] = useState<DonutView>("brisc");
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);

  const segments = useMemo<DonutSegment[]>(() => {
    if (view === "cve_verdicts" && vulnCounts) {
      return [
        {
          key: "exploitable",
          label: "Likely Exploitable",
          count: vulnCounts.exploitable,
          color: "#FF4D2E",
          bgClass: "bg-[#FFF1EE]",
          textClass: "text-[#D9381E]",
          href: "/vulnerabilities",
        },
        {
          key: "manual",
          label: "Needs Manual Review",
          count: vulnCounts.manualReview,
          color: "#0038A8",
          bgClass: "bg-[#0038A8]/10",
          textClass: "text-[#0038A8]",
          href: "/vulnerabilities",
        },
        {
          key: "waf",
          label: "Mitigated by Edge/WAF",
          count: vulnCounts.wafMitigated,
          color: "#60A5FA",
          bgClass: "bg-[#EFF6FF]",
          textClass: "text-[#1D4ED8]",
          href: "/vulnerabilities",
        },
        {
          key: "fp",
          label: "Likely False Positive",
          count: vulnCounts.falsePositive,
          color: "#CBD5E1",
          bgClass: "bg-[#F1F5F9]",
          textClass: "text-[#3B4C66]",
          href: "/vulnerabilities",
        },
      ];
    }

    const tc = tierCounts || {};
    return [
      {
        key: "Critical",
        label: "Critical",
        count: Number(tc.Critical ?? 0),
        color: "#FF4D2E",
        bgClass: "bg-[#FFF1EE]",
        textClass: "text-[#D9381E]",
        href: "/vulnerabilities",
      },
      {
        key: "High",
        label: "High",
        count: Number(tc.High ?? 0),
        color: "#0038A8",
        bgClass: "bg-[#0038A8]/10",
        textClass: "text-[#0038A8]",
        href: "/vulnerabilities",
      },
      {
        key: "Medium",
        label: "Medium",
        count: Number(tc.Medium ?? 0),
        color: "#60A5FA",
        bgClass: "bg-[#EFF6FF]",
        textClass: "text-[#1D4ED8]",
        href: "/assets",
      },
      {
        key: "Low",
        label: "Low",
        count: Number(tc.Low ?? 0),
        color: "#CBD5E1",
        bgClass: "bg-[#F1F5F9]",
        textClass: "text-[#3B4C66]",
        href: "/assets",
      },
    ];
  }, [tierCounts, vulnCounts, view]);

  const total = useMemo(
    () => segments.reduce((acc, s) => acc + s.count, 0),
    [segments]
  );

  const activeSegment = hoveredKey
    ? segments.find((s) => s.key === hoveredKey) || null
    : null;

  // SVG ring geometry
  const size = 176;
  const strokeWidth = 22;
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;

  const arcs = useMemo(() => {
    if (total === 0) return [];
    let offset = 0;
    return segments
      .filter((s) => s.count > 0)
      .map((s) => {
        const fraction = s.count / total;
        const length = Math.max(0, fraction * circumference - 2);
        const startOffset = offset;
        offset += fraction * circumference;
        return {
          ...s,
          fraction,
          dashArray: `${length} ${circumference - length}`,
          dashOffset: -startOffset,
        };
      });
  }, [segments, total, circumference]);

  return (
    <div className="flex h-full min-w-0 flex-col justify-between overflow-hidden rounded-2xl border border-[rgba(10,22,40,0.09)] bg-white p-4 shadow-[0_1px_2px_rgba(10,22,40,0.04)] sm:p-5">
      {/* Card Header */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[rgba(10,22,40,0.08)] pb-3.5">
        <div className="min-w-0">
          <p className="font-mono text-[10px] font-medium uppercase tracking-[0.12em] text-[#3B4C66]">
            RISK DISTRIBUTION
          </p>
          <h2 className="mt-0.5 font-display text-base font-semibold text-[#0A1628]">
            {view === "brisc" ? "Findings by B-RISC Severity" : "CVEs by Triage Verdict"}
          </h2>
        </div>

        {vulnCounts && (
          <div
            role="group"
            aria-label="Distribution view mode"
            className="inline-flex max-w-full flex-wrap items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-0.5"
          >
            <button
              type="button"
              aria-pressed={view === "brisc"}
              onClick={() => {
                setView("brisc");
                setHoveredKey(null);
              }}
              className={`h-7 rounded-full px-2.5 text-[11px] font-medium transition-all duration-200 ${
                view === "brisc"
                  ? "bg-white text-[#0A1628] shadow-sm"
                  : "text-[#3B4C66] hover:text-[#0A1628]"
              }`}
            >
              Severity
            </button>
            <button
              type="button"
              aria-pressed={view === "cve_verdicts"}
              onClick={() => {
                setView("cve_verdicts");
                setHoveredKey(null);
              }}
              className={`h-7 rounded-full px-2.5 text-[11px] font-medium transition-all duration-200 ${
                view === "cve_verdicts"
                  ? "bg-white text-[#0038A8] shadow-sm"
                  : "text-[#3B4C66] hover:text-[#0A1628]"
              }`}
            >
              Triage Verdicts
            </button>
          </div>
        )}
      </div>

      {/* Body */}
      {loading ? (
        <div className="my-6 flex items-center justify-center gap-6">
          <div className="h-40 w-40 animate-pulse rounded-full border-[20px] border-[#F1F5F9]" />
          <div className="flex-1 space-y-2.5">
            {[1, 2, 3, 4].map((i) => (
              <div key={i} className="h-7 animate-pulse rounded-lg bg-[#F7F9FC]" />
            ))}
          </div>
        </div>
      ) : total === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center py-10 text-center">
          <p className="text-sm font-medium text-[#0A1628]">No scored findings yet</p>
          <p className="mt-1 max-w-xs text-xs text-[#3B4C66]">
            Run a passive scan or load the banking demo to populate risk distribution.
          </p>
        </div>
      ) : (
        <div className="my-4 flex flex-col items-center gap-5 sm:flex-row">
          {/* Interactive SVG Donut */}
          <div className="relative flex shrink-0 items-center justify-center">
            <svg
              width={size}
              height={size}
              viewBox={`0 0 ${size} ${size}`}
              className="-rotate-90"
              role="img"
              aria-label="Risk distribution donut chart"
            >
              <circle
                cx={size / 2}
                cy={size / 2}
                r={radius}
                fill="none"
                stroke="#F1F5F9"
                strokeWidth={strokeWidth}
              />
              {arcs.map((arc) => {
                const isDimmed = hoveredKey !== null && hoveredKey !== arc.key;
                const isActive = hoveredKey === arc.key;
                return (
                  <circle
                    key={arc.key}
                    cx={size / 2}
                    cy={size / 2}
                    r={radius}
                    fill="none"
                    stroke={arc.color}
                    strokeWidth={isActive ? strokeWidth + 3 : strokeWidth}
                    strokeDasharray={arc.dashArray}
                    strokeDashoffset={arc.dashOffset}
                    strokeLinecap="butt"
                    opacity={isDimmed ? 0.28 : 1}
                    className="cursor-pointer transition-all duration-200"
                    onMouseEnter={() => setHoveredKey(arc.key)}
                    onMouseLeave={() => setHoveredKey(null)}
                  />
                );
              })}
            </svg>

            {/* Centered Metric Readout */}
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
              <span
                className={`font-display text-3xl font-bold tracking-[-0.03em] tabular-nums ${
                  activeSegment?.key === "Critical" || activeSegment?.key === "exploitable"
                    ? "text-[#FF4D2E]"
                    : "text-[#0A1628]"
                }`}
              >
                {activeSegment ? activeSegment.count : total}
              </span>
              <span className="mt-0.5 max-w-[100px] truncate font-mono text-[10px] uppercase tracking-wider text-[#3B4C66]">
                {activeSegment
                  ? `${formatPercent(activeSegment.count / total, { isRatio: true, decimals: 0 })} · ${activeSegment.label}`
                  : view === "brisc"
                    ? "TOTAL RISKS"
                    : "TOTAL CVES"}
              </span>
            </div>
          </div>

          {/* Interactive Legend */}
          <div className="w-full flex-1 space-y-1.5">
            {segments.map((seg) => {
              const pct = total > 0 ? (seg.count / total) * 100 : 0;
              const isHovered = hoveredKey === seg.key;
              return (
                <Link
                  key={seg.key}
                  href={seg.href}
                  onMouseEnter={() => setHoveredKey(seg.key)}
                  onMouseLeave={() => setHoveredKey(null)}
                  className={`flex items-center justify-between gap-2 rounded-xl px-3 py-2 transition-colors duration-200 ${
                    isHovered ? "bg-[#F7F9FC]" : "hover:bg-[#F7F9FC]"
                  }`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      className="h-2.5 w-2.5 shrink-0 rounded-full"
                      style={{ backgroundColor: seg.color }}
                    />
                    <span className="truncate text-xs font-medium text-[#0A1628]">
                      {seg.label}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2 font-mono text-xs tabular-nums">
                    <strong className="text-[#0A1628]">{seg.count}</strong>
                    <span className="w-10 text-right text-[11px] text-[#3B4C66]">
                      {formatPercent(pct, { decimals: 0 })}
                    </span>
                  </div>
                </Link>
              );
            })}
          </div>
        </div>
      )}

      {/* Footer Link */}
      <div className="flex items-center justify-between border-t border-[rgba(10,22,40,0.08)] pt-3 text-xs">
        <span className="font-mono text-[10px] uppercase tracking-wider text-[#3B4C66]">
          SOURCE: {view === "brisc" ? "B-RISC ENGINE" : "TWO-STAGE CVE TRIAGE"}
        </span>
        <Link
          href="/vulnerabilities"
          className="inline-flex items-center gap-1 font-medium text-[#0038A8] transition-colors hover:text-[#002884]"
        >
          Inspect Findings <ArrowRight className="h-3 w-3" />
        </Link>
      </div>
    </div>
  );
}
