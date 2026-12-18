"use client";

import React, { useId } from "react";

interface CobaltGlassDiscsProps {
  variant?: "hero" | "banner";
  captionLeft?: string;
  captionRight?: string;
  children?: React.ReactNode;
}

/**
 * Refined translucent cobalt glass-disc surface on a solid deep royal cobalt base.
 * Clean Apple-minimal depth without distracting reticles or visual clutter.
 */
export function CobaltGlassDiscs({
  variant = "hero",
  captionLeft,
  captionRight,
  children,
}: CobaltGlassDiscsProps) {
  const uid = useId().replace(/:/g, "");
  const deepId = `discDeep-${uid}`;
  const brightId = `discBright-${uid}`;

  return (
    <div
      className={`relative overflow-hidden rounded-2xl border border-white/15 bg-[#001F6B] text-white ${
        variant === "hero" ? "px-6 py-5 sm:px-8 sm:py-6" : "px-6 py-6 sm:px-8 sm:py-8"
      }`}
    >
      {/* Subtle Overlapping Translucent Cobalt Spheres */}
      <svg
        viewBox="0 0 1200 280"
        preserveAspectRatio="xMidYMid slice"
        className="pointer-events-none absolute inset-0 h-full w-full"
        aria-hidden="true"
      >
        <defs>
          <radialGradient id={deepId} cx="35%" cy="30%" r="70%">
            <stop offset="0%" stopColor="#3B82F6" stopOpacity="0.34" />
            <stop offset="60%" stopColor="#002B80" stopOpacity="0.65" />
            <stop offset="100%" stopColor="#0B1F5E" stopOpacity="0.85" />
          </radialGradient>
          <radialGradient id={brightId} cx="30%" cy="28%" r="72%">
            <stop offset="0%" stopColor="#93C5FD" stopOpacity="0.28" />
            <stop offset="55%" stopColor="#1D4ED8" stopOpacity="0.48" />
            <stop offset="100%" stopColor="#002270" stopOpacity="0.82" />
          </radialGradient>
        </defs>

        <circle cx="220" cy="145" r="130" fill={`url(#${deepId})`} />
        <circle
          cx="460"
          cy="135"
          r="150"
          fill={`url(#${brightId})`}
          stroke="rgba(255,255,255,0.12)"
          strokeWidth="1"
        />
        <circle cx="740" cy="145" r="155" fill={`url(#${deepId})`} />
        <circle
          cx="980"
          cy="140"
          r="135"
          fill={`url(#${brightId})`}
          stroke="rgba(255,255,255,0.12)"
          strokeWidth="1"
        />
      </svg>

      {/* Dark-Cobalt Readability Scrim (WCAG AAA Contrast) */}
      <div
        className="pointer-events-none absolute inset-0 bg-gradient-to-r from-[#001A5C]/90 via-[#00247A]/62 to-[#001A5C]/88"
        aria-hidden="true"
      />

      {/* Foreground Content */}
      <div className="relative z-10 flex flex-col gap-4">
        {(captionLeft || captionRight) && (
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/15 pb-3 font-mono text-[11px] uppercase tracking-[0.1em] text-[#D6E4FF]">
            <span className="break-words">{captionLeft}</span>
            <span className="whitespace-nowrap text-white/85">{captionRight}</span>
          </div>
        )}
        <div className="w-full">{children}</div>
      </div>
    </div>
  );
}
