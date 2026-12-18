"use client";

import React from "react";
import type { PrioritizedRiskItem } from "@/types/aegis";
import { formatFixed, isValidNumber } from "@/lib/formatters";

interface BriscBreakdownBarProps {
  breakdown: PrioritizedRiskItem["score_breakdown"];
  compact?: boolean;
}

const FACTOR_META = [
  { key: "exploitability", label: "Exploitability", weightLabel: "25%", color: "bg-[#FF4D2E]" },
  { key: "business_criticality", label: "Criticality", weightLabel: "25%", color: "bg-[#0038A8]" },
  { key: "exposure", label: "Exposure", weightLabel: "20%", color: "bg-[#1D4ED8]" },
  { key: "edge_waf_gap", label: "WAF Gap", weightLabel: "15%", color: "bg-[#60A5FA]" },
  { key: "confidence", label: "Confidence", weightLabel: "15%", color: "bg-[#0A1628]" },
] as const;

export function BriscBreakdownBar({ breakdown, compact = false }: BriscBreakdownBarProps) {
  const factors = breakdown.factors;

  return (
    <div className="space-y-3">
      {/* Stacked 5-factor proportional bar */}
      <div className="flex h-2 w-full overflow-hidden rounded-full bg-[#E9EEF7]">
        {FACTOR_META.map((item) => {
          const factor = factors[item.key];
          const widthPct = isValidNumber(factor?.weighted_points)
            ? Math.max(0, Math.min(100, factor.weighted_points))
            : 0;
          return (
            <div
              key={item.key}
              style={{ width: `${widthPct}%` }}
              title={`${item.label} (${item.weightLabel}): ${formatFixed(factor?.score, 0)}/100 -> +${formatFixed(factor?.weighted_points, 1)} pts`}
              className={`${item.color} transition-all duration-300`}
            />
          );
        })}
      </div>

      {/* Factor Breakdown Grid */}
      {!compact ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          {FACTOR_META.map((item) => {
            const f = factors[item.key];
            return (
              <div
                key={item.key}
                className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-3"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 font-mono text-[10px] uppercase tracking-wider text-[#4A5B75]">
                    <span className={`h-2 w-2 rounded-full ${item.color}`} />
                    {item.label}
                  </span>
                  <span className="font-mono text-[10px] text-[#4A5B75]">{item.weightLabel}</span>
                </div>
                <div className="mt-1.5 flex items-baseline gap-1.5">
                  <span className="font-display text-lg font-semibold text-[#0A1628] tabular-nums">
                    +{formatFixed(f?.weighted_points, 1)}
                  </span>
                  <span className="font-mono text-[10px] text-[#3B4C66] tabular-nums">
                    ({formatFixed(f?.score, 0)}/100)
                  </span>
                </div>
                <p className="mt-1 text-[11px] leading-snug text-[#4A5B75]">{f?.reason || "Not available"}</p>
              </div>
            );
          })}
        </div>
      ) : (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-[10px] text-[#4A5B75]">
          {FACTOR_META.map((item) => (
            <span key={item.key} className="inline-flex items-center gap-1">
              <span className={`h-1.5 w-1.5 rounded-full ${item.color}`} />
              {item.label}: <strong className="text-[#0A1628] tabular-nums">{formatFixed(factors[item.key]?.weighted_points, 1)}</strong>
            </span>
          ))}
        </div>
      )}
    </div>
  );
}
