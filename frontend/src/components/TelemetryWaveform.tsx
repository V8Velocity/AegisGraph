"use client";

import React, { useMemo, useState } from "react";
import type { TriageFunnelResponse } from "@/types/aegis";
import { formatReductionPercent, isValidNumber, NOT_AVAILABLE } from "@/lib/formatters";

interface TelemetryWaveformProps {
  funnel: TriageFunnelResponse | null;
}

/**
 * Compact, high-contrast thin vertical-bar telemetry waveform on Deep Royal Cobalt
 * with Vermilion Coral (#FF4D2E) noise-reduction headline metric.
 */
export function TelemetryWaveform({ funnel }: TelemetryWaveformProps) {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

  const stages = useMemo(() => {
    const raw = isValidNumber(funnel?.raw_cves_matched) ? funnel.raw_cves_matched : 0;
    const cpe = isValidNumber(funnel?.after_cpe_norm) ? funnel.after_cpe_norm : 0;
    const epss = isValidNumber(funnel?.after_epss_kev) ? funnel.after_epss_kev : 0;
    const actionable = isValidNumber(funnel?.verified_actionable) ? funnel.verified_actionable : 0;
    return [
      { key: "raw", label: "01 · Raw Banner Matches", value: raw, desc: "Unfiltered banner & product matches" },
      { key: "cpe", label: "02 · CPE 2.3 Normalized", value: cpe, desc: "OS mismatches dropped" },
      { key: "epss", label: "03 · EPSS + CISA KEV", value: epss, desc: "OS backports & low-EPSS filtered" },
      { key: "verified", label: "04 · Prioritized Actionable", value: actionable, desc: "Remaining after Edge/WAF triage" },
    ];
  }, [funnel]);

  const bars = useMemo(() => {
    const maxVal = Math.max(stages[0].value, 1);
    const totalBars = 64;
    const result: Array<{
      heightPct: number;
      stageIndex: number;
      isPeak: boolean;
      isCoralZone: boolean;
    }> = [];

    for (let i = 0; i < totalBars; i++) {
      const t = i / (totalBars - 1);
      const seg = t * 3;
      const idx = Math.min(2, Math.floor(seg));
      const frac = seg - idx;
      const v0 = stages[idx].value / maxVal;
      const v1 = stages[idx + 1].value / maxVal;
      const smooth = (1 - Math.cos(frac * Math.PI)) / 2;
      const base = v0 + (v1 - v0) * smooth;
      const harmonic = 0.04 * Math.sin(i * 1.15) + 0.02 * Math.cos(i * 2.3);
      const heightPct = Math.max(10, Math.min(100, Math.round((base + harmonic) * 92)));
      const stageIndex = Math.min(3, Math.floor((i / totalBars) * 4));
      result.push({
        heightPct,
        stageIndex,
        isPeak: i >= 4 && i <= 9,
        isCoralZone: stageIndex === 3,
      });
    }
    return result;
  }, [stages]);

  const hasValidFunnel = Boolean(funnel && funnel.raw_cves_matched > 0);
  const eliminatedCount = hasValidFunnel && funnel
    ? Math.max(0, funnel.raw_cves_matched - funnel.verified_actionable)
    : 0;
  const reductionLabel = hasValidFunnel && funnel
    ? formatReductionPercent(funnel.raw_cves_matched, eliminatedCount, 1)
    : null;
  const activeStage = hoveredIdx !== null ? stages[bars[hoveredIdx].stageIndex] : null;

  return (
    <section className="relative overflow-hidden border-t border-white/15 bg-[#002884] bg-gradient-to-br from-[#003099] via-[#00267D] to-[#001A5C] py-12 text-white lg:py-14">
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 opacity-45"
        style={{
          backgroundImage:
            "radial-gradient(rgba(214, 228, 255, 0.22) 1px, transparent 1px)",
          backgroundSize: "24px 24px",
        }}
      />
      <div className="relative z-10 mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        {/* Top Row: Compact Heading + Vermilion Coral Headline Metric */}
        <div className="flex flex-col justify-between gap-6 border-b border-white/15 pb-6 lg:flex-row lg:items-end">
          <div>
            <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#D6E4FF]">
              02 · TWO-STAGE AI TRIAGE TELEMETRY
            </p>
            <h2 className="mt-2 font-display text-2xl font-semibold tracking-[-0.025em] text-white sm:text-[32px]">
              CVE Noise Reduction
            </h2>
            <p className="mt-1.5 max-w-xl text-sm leading-relaxed text-[#D6E4FF]">
              Eliminates OS backports, platform mismatches, and WAF-mitigated vectors before
              alerts reach banking SOC analysts.
            </p>
          </div>

          <div className="lg:text-right">
            <p className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#D6E4FF]">
              TRIAGE NOISE FILTERED
            </p>
            <div className="mt-1 font-display text-4xl font-bold tracking-[-0.03em] text-[#FF4D2E] tabular-nums sm:text-[44px]">
              {reductionLabel || NOT_AVAILABLE}
            </div>
            <p className="mt-1 font-mono text-xs text-white/90 tabular-nums">
              {hasValidFunnel && funnel
                ? `${eliminatedCount} filtered · ${funnel.raw_cves_matched} raw -> ${funnel.verified_actionable} actionable`
                : "No CVE triage matches recorded for this scan"}
            </p>
          </div>
        </div>

        {/* Vertical-Bar Waveform Canvas */}
        <div className="relative mt-6">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] text-[#D6E4FF]">
            <span>
              {activeStage
                ? `${activeStage.label} — ${activeStage.value} CVEs (${activeStage.desc})`
                : "Hover waveform bars to inspect triage stages"}
            </span>
            <span className="text-white/80">NVD 2.0 · FIRST EPSS · CISA KEV · AI JUDGE</span>
          </div>

          <div className="flex h-36 items-end gap-[3px] border-b border-white/20 pb-2 sm:gap-[4px]">
            {bars.map((bar, idx) => {
              const isHovered = hoveredIdx === idx;
              return (
                <button
                  key={idx}
                  type="button"
                  aria-label={`Stage ${bar.stageIndex + 1} telemetry bar`}
                  onMouseEnter={() => setHoveredIdx(idx)}
                  onMouseLeave={() => setHoveredIdx(null)}
                  className="group relative flex h-full flex-1 items-end focus:outline-none"
                >
                  <span
                    style={{ height: `${bar.heightPct}%` }}
                    className={`w-full rounded-t-full transition-all duration-200 ${
                      isHovered
                        ? "bg-white"
                        : bar.isCoralZone
                          ? "bg-[#FF4D2E]"
                          : bar.isPeak
                            ? "bg-white/90"
                            : "bg-[#B8CCF0]/60 group-hover:bg-white"
                    }`}
                  />
                </button>
              );
            })}
          </div>

          {/* 4-Column Stage Readout Strip */}
          <div className="mt-6 grid grid-cols-2 gap-4 lg:grid-cols-4 lg:gap-6">
            {stages.map((stage, idx) => (
              <div key={stage.key} className="border-t border-white/15 pt-3">
                <p className="font-mono text-[11px] uppercase tracking-wider text-[#D6E4FF]">
                  {stage.label}
                </p>
                <p
                  className={`mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] tabular-nums sm:text-[28px] ${
                    idx === 3 ? "text-[#FF4D2E]" : "text-white"
                  }`}
                >
                  {hasValidFunnel ? stage.value : NOT_AVAILABLE}
                </p>
                <p className="mt-1 text-xs text-[#D6E4FF]/90">{stage.desc}</p>
              </div>
            ))}
          </div>

          {/* Verdict Distribution Chips */}
          {funnel && (
            <div className="mt-6 flex flex-wrap items-center gap-2 border-t border-white/15 pt-4 font-mono text-[11px]">
              <span className="mr-1 text-[#D6E4FF]">VERDICTS:</span>
              {Object.entries(funnel.verdict_breakdown).map(([verdict, count]) => (
                <span
                  key={verdict}
                  className={`inline-flex h-6 items-center gap-1.5 rounded-full border px-3 ${
                    verdict === "Likely Exploitable"
                      ? "border-[#FF4D2E]/70 bg-[#FF4D2E]/20 text-white"
                      : "border-white/20 bg-white/10 text-[#E2ECFF]"
                  }`}
                >
                  <span>{verdict}:</span>
                  <strong className="text-white tabular-nums">{count}</strong>
                </span>
              ))}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
