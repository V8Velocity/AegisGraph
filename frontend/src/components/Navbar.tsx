"use client";

import React from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ShieldCheck, Radio, Loader2 } from "lucide-react";
import { useAegis } from "@/context/AegisContext";

const NAV_LINKS = [
  { href: "/", label: "Overview" },
  { href: "/graph", label: "Attack Graph" },
  { href: "/assets", label: "Assets" },
  { href: "/apis", label: "APIs" },
  { href: "/vulnerabilities", label: "CVEs" },
  { href: "/supply-chain", label: "Supply Chain" },
  { href: "/drift", label: "Drift" },
];

export function Navbar() {
  const pathname = usePathname();
  const { scanMode, setScanMode, isScanning, triggerScan, backendOnline } = useAegis();

  return (
    <header className="sticky top-0 z-40 border-b border-[rgba(10,22,40,0.08)] bg-white/95 backdrop-blur-md">
      <div className="mx-auto flex h-14 max-w-[1360px] flex-nowrap items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
        {/* Left: Minimalist Wordmark + Compact Passive Status */}
        <div className="flex shrink-0 items-center gap-3">
          <Link href="/" className="group flex shrink-0 items-center gap-2 whitespace-nowrap">
            <span className="relative flex h-6 w-7 shrink-0 items-center justify-center">
              <span className="absolute left-0 h-5 w-5 rounded-full bg-[#0038A8] transition-transform duration-200 group-hover:-translate-x-0.5" />
              <span className="absolute right-0 h-5 w-5 rounded-full bg-[#1D4ED8]/75 ring-1 ring-white/70 transition-transform duration-200 group-hover:translate-x-0.5" />
            </span>
            <span className="whitespace-nowrap font-display text-[17px] font-bold tracking-[-0.03em] text-[#0A1628]">
              AegisGraph
            </span>
          </Link>

          <span className="hidden h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.09)] bg-[#F7F9FC] px-2.5 font-mono text-[10px] font-medium uppercase tracking-wider text-[#3B4C66] xl:inline-flex">
            <ShieldCheck className="h-3 w-3 shrink-0 text-[#0038A8]" />
            PASSIVE · AUTHORIZED
          </span>
        </div>

        {/* Center: Single-Line Navigation */}
        <nav aria-label="Primary navigation" className="hidden min-w-0 flex-nowrap items-center gap-1 lg:flex">
          {NAV_LINKS.map((item) => {
            const active =
              item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                className={`relative inline-flex h-9 shrink-0 items-center whitespace-nowrap rounded-full px-3 text-[13px] font-medium transition-colors duration-200 ${
                  active
                    ? "bg-[#0038A8]/[0.07] text-[#0038A8]"
                    : "text-[#3B4C66] hover:bg-[#F7F9FC] hover:text-[#0A1628]"
                }`}
              >
                {item.label}
                {active && (
                  <span className="absolute inset-x-3 -bottom-[10px] h-[2px] rounded-full bg-[#0038A8]" />
                )}
              </Link>
            );
          })}
        </nav>

        {/* Right: Segmented Mode Control + Standardized 36px Primary CTA */}
        <div className="flex shrink-0 flex-nowrap items-center gap-2">
          <div
            role="group"
            aria-label="Scan execution mode"
            className="hidden h-9 shrink-0 flex-nowrap items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-0.5 sm:flex"
          >
            <button
              type="button"
              aria-pressed={scanMode === "snapshot_replay"}
              onClick={() => setScanMode("snapshot_replay")}
              className={`h-8 shrink-0 whitespace-nowrap rounded-full px-3 text-xs font-medium transition-all duration-200 ${
                scanMode === "snapshot_replay"
                  ? "bg-white text-[#0A1628] shadow-sm"
                  : "text-[#3B4C66] hover:text-[#0A1628]"
              }`}
            >
              Demo
            </button>
            <button
              type="button"
              aria-pressed={scanMode === "live_passive"}
              onClick={() => setScanMode("live_passive")}
              className={`h-8 shrink-0 whitespace-nowrap rounded-full px-3 text-xs font-medium transition-all duration-200 ${
                scanMode === "live_passive"
                  ? "bg-white text-[#0038A8] shadow-sm"
                  : "text-[#3B4C66] hover:text-[#0A1628]"
              }`}
            >
              Live
            </button>
          </div>

          <button
            type="button"
            disabled={isScanning || !backendOnline}
            onClick={() => void triggerScan()}
            className={`inline-flex h-9 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-3 text-xs font-semibold text-white transition-all duration-200 active:scale-[0.98] disabled:opacity-50 sm:gap-2 sm:px-4 sm:text-[13px] ${
              isScanning
                ? "bg-[#FF4D2E] hover:bg-[#E03D20]"
                : "bg-[#0038A8] hover:bg-[#002884] hover:shadow-sm"
            }`}
          >
            {isScanning ? (
              <>
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                <span>Scanning…</span>
              </>
            ) : (
              <>
                <Radio className="h-3.5 w-3.5 shrink-0" />
                <span className="hidden sm:inline">Run Passive Scan</span>
                <span className="sm:hidden">Run Scan</span>
              </>
            )}
          </button>
        </div>
      </div>

      {/* Tablet / Mobile secondary horizontal nav strip */}
      <nav
        aria-label="Mobile navigation"
        className="flex items-center gap-1 overflow-x-auto border-t border-[rgba(10,22,40,0.08)] px-4 py-2 lg:hidden"
      >
        {NAV_LINKS.map((item) => {
          const active =
            item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
          return (
            <Link
              key={item.href}
              href={item.href}
              aria-current={active ? "page" : undefined}
              className={`inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full px-3 text-xs font-medium transition-colors duration-200 ${
                active
                  ? "bg-[#0038A8] text-white"
                  : "text-[#3B4C66] hover:bg-[#F7F9FC] hover:text-[#0A1628]"
              }`}
            >
              {item.label}
            </Link>
          );
        })}
        <button
          type="button"
          onClick={() =>
            setScanMode(scanMode === "snapshot_replay" ? "live_passive" : "snapshot_replay")
          }
          className="ml-auto inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.14)] bg-[#F7F9FC] px-3 font-mono text-[10px] font-semibold uppercase text-[#0A1628] sm:hidden"
        >
          Mode: {scanMode === "snapshot_replay" ? "Demo" : "Live"}
        </button>
      </nav>
    </header>
  );
}
