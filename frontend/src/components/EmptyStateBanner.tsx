"use client";

import React from "react";
import { Radio, AlertTriangle } from "lucide-react";
import { useAegis } from "@/context/AegisContext";

interface EmptyStateBannerProps {
  title?: string;
  description?: string;
}

export function EmptyStateBanner({
  title = "No passive discovery data yet",
  description = "Load the AU Small Finance Bank deterministic snapshot or run a live passive scan within your authorized scope.",
}: EmptyStateBannerProps) {
  const { backendOnline, isScanning, loadAuBankDemo } = useAegis();

  if (!backendOnline) {
    return (
      <div className="rounded-2xl border border-[#FF4D2E]/30 bg-[#FFF1EE] p-8 text-center">
        <AlertTriangle className="mx-auto h-7 w-7 text-[#FF4D2E]" />
        <h3 className="mt-3 font-display text-xl font-semibold text-[#0A1628]">
          FastAPI Backend Offline
        </h3>
        <p className="mx-auto mt-2 max-w-lg text-sm text-[#4A5B75]">
          Start the AegisGraph backend on{" "}
          <code className="font-mono text-[#0038A8]">http://localhost:8000</code> via{" "}
          <code className="font-mono text-[#0A1628]">docker compose up --build</code> or{" "}
          <code className="font-mono text-[#0A1628]">uvicorn app.main:app --port 8000</code>.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-8 text-center">
      <p className="font-mono text-[11px] uppercase tracking-[0.12em] text-[#0038A8]">
        READY FOR PASSIVE DISCOVERY
      </p>
      <h3 className="mt-2 font-display text-xl font-semibold text-[#0A1628]">{title}</h3>
      <p className="mx-auto mt-2 max-w-xl text-sm text-[#3B4C66]">{description}</p>
      <button
        type="button"
        disabled={isScanning}
        onClick={() => void loadAuBankDemo()}
        className="mt-6 inline-flex h-10 items-center gap-2 rounded-full bg-[#0038A8] px-5 text-[13px] font-semibold text-white transition-all duration-200 hover:bg-[#002884] active:scale-[0.98] disabled:opacity-50"
      >
        <Radio className="h-4 w-4" />
        {isScanning
          ? "Running 2-Scan Banking Sandbox..."
          : "Load Banking Demo (2-Scan Drift)"}
      </button>
    </div>
  );
}
