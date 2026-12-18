"use client";

import React from "react";
import { Database, FlaskConical, Radio } from "lucide-react";
import type { DataSourceInfo } from "@/lib/formatters";

interface DataSourceBadgeProps {
  source: DataSourceInfo;
}

/**
 * Explicit visual source badge distinguishing Synthetic Demo Data,
 * Live Passive OSINT, and Imported Scope records.
 */
export function DataSourceBadge({ source }: DataSourceBadgeProps) {
  if (source.kind === "synthetic_demo") {
    return (
      <span
        title={source.description}
        className="inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-amber-300/80 bg-amber-50 px-2.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-amber-900"
      >
        <FlaskConical className="h-3 w-3 shrink-0 text-amber-700" />
        {source.shortLabel}
      </span>
    );
  }

  if (source.kind === "live_passive") {
    return (
      <span
        title={source.description}
        className="inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[#0038A8]/25 bg-[#0038A8]/10 px-2.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#0038A8]"
      >
        <Radio className="h-3 w-3 shrink-0 text-[#0038A8]" />
        {source.shortLabel}
      </span>
    );
  }

  return (
    <span
      title={source.description}
      className="inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.14)] bg-[#F7F9FC] px-2.5 font-mono text-[10px] font-semibold uppercase tracking-wide text-[#3B4C66]"
    >
      <Database className="h-3 w-3 shrink-0 text-[#3B4C66]" />
      {source.shortLabel}
    </span>
  );
}
