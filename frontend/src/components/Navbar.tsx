"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { AnimatePresence, motion } from "framer-motion";
import { ShieldCheck, Radio, Loader2, Menu, X, UserCog } from "lucide-react";
import { useAegis } from "@/context/AegisContext";

const NAV_LINKS = [
  { href: "/", label: "Overview" },
  { href: "/graph", label: "Attack Graph" },
  { href: "/assets", label: "Assets" },
  { href: "/apis", label: "APIs" },
  { href: "/vulnerabilities", label: "CVEs" },
  { href: "/supply-chain", label: "Supply Chain" },
  { href: "/drift", label: "Drift" },
  { href: "/threat-intel", label: "Threat Intel" },
  { href: "/ops", label: "Ops & Eval" },
];

const ROLE_SHORT_LABELS: Record<string, string> = {
  SECURITY_ADMIN: "ADMIN",
  SOC_ANALYST: "ANALYST",
  CISO_VIEWER: "CISO",
};

export function Navbar() {
  const pathname = usePathname();
  const { scanMode, setScanMode, actorRole, isScanning, triggerScan, backendOnline } = useAegis();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  // Auto-close mobile drawer whenever route changes
  useEffect(() => {
    setMobileMenuOpen(false);
  }, [pathname]);

  // Escape key closes mobile drawer + lock background scroll while open
  useEffect(() => {
    if (!mobileMenuOpen) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMobileMenuOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKeyDown);
    };
  }, [mobileMenuOpen]);

  return (
    <>
      <header className="sticky top-0 z-40 border-b border-[rgba(10,22,40,0.08)] bg-white/95 backdrop-blur-md">
        <div className="mx-auto flex h-[60px] max-w-[1360px] flex-nowrap items-center justify-between gap-2 px-4 sm:px-6 xl:h-14 xl:gap-3 xl:px-8">
          {/* Left: Minimalist Wordmark + Compact Passive Status */}
          <div className="flex min-w-0 shrink-0 items-center gap-2 sm:gap-2.5">
            <Link href="/" className="group flex shrink-0 items-center gap-2 whitespace-nowrap">
              <span className="relative flex h-6 w-7 shrink-0 items-center justify-center">
                <span className="absolute left-0 h-5 w-5 rounded-full bg-[#0038A8] transition-transform duration-200 group-hover:-translate-x-0.5" />
                <span className="absolute right-0 h-5 w-5 rounded-full bg-[#1D4ED8]/75 ring-1 ring-white/70 transition-transform duration-200 group-hover:translate-x-0.5" />
              </span>
              <span className="whitespace-nowrap font-display text-[17px] font-bold tracking-[-0.03em] text-[#0A1628]">
                AegisGraph
              </span>
            </Link>

            {/* Mobile & Tablet (< xl): Compact PASSIVE dot badge */}
            <span
              title="Passive-only authorized scope"
              className="inline-flex h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.09)] bg-[#F7F9FC] px-2 font-mono text-[9.5px] font-semibold uppercase tracking-wider text-[#3B4C66] xl:hidden"
            >
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-[#0038A8]" />
              PASSIVE
            </span>

            {/* Wide Desktop (>= 2xl): Full PASSIVE · AUTHORIZED badge */}
            <span className="hidden h-6 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full border border-[rgba(10,22,40,0.09)] bg-[#F7F9FC] px-2.5 font-mono text-[10px] font-medium uppercase tracking-wider text-[#3B4C66] 2xl:inline-flex">
              <ShieldCheck className="h-3 w-3 shrink-0 text-[#0038A8]" />
              PASSIVE · AUTHORIZED
            </span>
          </div>

          {/* Center: Crisp Single-Line Desktop Navigation (>= xl / 1280px) */}
          <nav
            aria-label="Primary navigation"
            className="hidden min-w-0 flex-nowrap items-center gap-0.5 xl:flex"
          >
            {NAV_LINKS.map((item) => {
              const active =
                item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={`relative inline-flex h-9 shrink-0 items-center whitespace-nowrap rounded-full px-2.5 text-[12.5px] font-medium transition-colors duration-200 ${
                    active
                      ? "bg-[#0038A8]/[0.07] text-[#0038A8]"
                      : "text-[#3B4C66] hover:bg-[#F7F9FC] hover:text-[#0A1628]"
                  }`}
                >
                  {item.label}
                  {active && (
                    <span className="absolute inset-x-2.5 -bottom-[10px] h-[2px] rounded-full bg-[#0038A8]" />
                  )}
                </Link>
              );
            })}
          </nav>

          {/* Right: Desktop Mode/Role/CTA + Mobile/Tablet Compact Scan & Hamburger */}
          <div className="flex shrink-0 flex-nowrap items-center gap-2">
            {actorRole !== "SECURITY_ADMIN" && (
              <Link
                href="/ops?tab=audit"
                title={`Active RBAC Role: ${actorRole}. Click to switch role.`}
                className={`hidden h-8 shrink-0 items-center whitespace-nowrap rounded-full border px-2.5 font-mono text-[10px] font-semibold uppercase tracking-wide transition-colors xl:inline-flex ${
                  actorRole === "CISO_VIEWER"
                    ? "border-[#FF4D2E]/35 bg-[#FFF1EE] text-[#D9381E]"
                    : "border-[#0038A8]/25 bg-[#0038A8]/10 text-[#0038A8]"
                }`}
              >
                {ROLE_SHORT_LABELS[actorRole] || actorRole}
              </Link>
            )}

            {/* Desktop Segmented Mode Control (>= xl) */}
            <div
              role="group"
              aria-label="Scan execution mode"
              className="hidden h-9 shrink-0 flex-nowrap items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-0.5 xl:flex"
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

            {/* Primary Scan CTA (Compact "Scan" on < xl, full "Run Passive Scan" on >= xl) */}
            <button
              type="button"
              disabled={isScanning || !backendOnline}
              onClick={() => void triggerScan()}
              className={`inline-flex h-10 shrink-0 items-center gap-1.5 whitespace-nowrap rounded-full px-3.5 text-xs font-semibold text-white transition-all duration-200 active:scale-[0.98] disabled:opacity-50 xl:h-9 xl:gap-2 xl:px-4 xl:text-[13px] ${
                isScanning
                  ? "bg-[#FF4D2E] hover:bg-[#E03D20]"
                  : "bg-[#0038A8] hover:bg-[#002884] hover:shadow-sm"
              }`}
            >
              {isScanning ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" />
                  <span className="hidden sm:inline">Scanning…</span>
                  <span className="sm:hidden">Scan…</span>
                </>
              ) : (
                <>
                  <Radio className="h-3.5 w-3.5 shrink-0" />
                  <span className="hidden xl:inline">Run Passive Scan</span>
                  <span className="xl:hidden">Scan</span>
                </>
              )}
            </button>

            {/* Mobile & Tablet (< xl): Accessible Hamburger Toggle */}
            <button
              type="button"
              aria-label={mobileMenuOpen ? "Close navigation menu" : "Open navigation menu"}
              aria-expanded={mobileMenuOpen}
              aria-controls="mobile-nav-drawer"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              className="inline-flex h-10 w-10 min-h-[40px] min-w-[40px] shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors hover:border-[#0038A8] hover:text-[#0038A8] xl:hidden"
            >
              {mobileMenuOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
            </button>
          </div>
        </div>
      </header>

      {/* Mobile & Tablet (< xl) Full-Height Slide-Over Navigation Drawer */}
      <AnimatePresence>
        {mobileMenuOpen && (
          <>
            <motion.div
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.2 }}
              onClick={() => setMobileMenuOpen(false)}
              aria-hidden="true"
              className="fixed inset-0 z-50 bg-[#0A1628]/45 backdrop-blur-[2px] xl:hidden"
            />
            <motion.aside
              id="mobile-nav-drawer"
              role="dialog"
              aria-modal="true"
              aria-label="Mobile navigation menu"
              initial={{ x: "100%" }}
              animate={{ x: 0 }}
              exit={{ x: "100%" }}
              transition={{ type: "spring", stiffness: 360, damping: 36 }}
              className="fixed right-0 top-0 z-50 flex h-full w-full max-w-[320px] flex-col border-l border-[rgba(10,22,40,0.12)] bg-white shadow-2xl xl:hidden"
            >
              {/* Drawer Sticky Header */}
              <div className="flex h-[60px] items-center justify-between border-b border-[rgba(10,22,40,0.08)] px-5">
                <div className="flex items-center gap-2">
                  <span className="relative flex h-5 w-6 shrink-0 items-center justify-center">
                    <span className="absolute left-0 h-4 w-4 rounded-full bg-[#0038A8]" />
                    <span className="absolute right-0 h-4 w-4 rounded-full bg-[#1D4ED8]/75 ring-1 ring-white/70" />
                  </span>
                  <span className="font-display text-base font-bold tracking-[-0.03em] text-[#0A1628]">
                    AegisGraph
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close navigation menu"
                  className="inline-flex h-10 w-10 min-h-[40px] min-w-[40px] items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] text-[#3B4C66] hover:bg-[#F7F9FC] hover:text-[#0A1628]"
                >
                  <X className="h-5 w-5" />
                </button>
              </div>

              {/* Governance Status + Mode Switcher */}
              <div className="space-y-3 border-b border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] px-5 py-4">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex h-7 items-center gap-1.5 rounded-full border border-[#0038A8]/20 bg-white px-3 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                    <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[#0038A8]" />
                    PASSIVE · AUTHORIZED
                  </span>
                  <Link
                    href="/ops?tab=audit"
                    onClick={() => setMobileMenuOpen(false)}
                    className={`inline-flex h-7 items-center gap-1 rounded-full border px-2.5 font-mono text-[10px] font-semibold uppercase ${
                      actorRole === "CISO_VIEWER"
                        ? "border-[#FF4D2E]/35 bg-[#FFF1EE] text-[#D9381E]"
                        : "border-[rgba(10,22,40,0.12)] bg-white text-[#3B4C66]"
                    }`}
                  >
                    <UserCog className="h-3 w-3" />
                    {ROLE_SHORT_LABELS[actorRole] || actorRole}
                  </Link>
                </div>

                <div>
                  <p className="mb-1.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#3B4C66]">
                    Execution Mode
                  </p>
                  <div
                    role="group"
                    aria-label="Mobile scan execution mode"
                    className="grid grid-cols-2 gap-1 rounded-full border border-[rgba(10,22,40,0.12)] bg-white p-1"
                  >
                    <button
                      type="button"
                      aria-pressed={scanMode === "snapshot_replay"}
                      onClick={() => setScanMode("snapshot_replay")}
                      className={`h-9 rounded-full text-xs font-semibold transition-all ${
                        scanMode === "snapshot_replay"
                          ? "bg-[#0038A8] text-white shadow-sm"
                          : "text-[#3B4C66] hover:text-[#0A1628]"
                      }`}
                    >
                      Demo Snapshot
                    </button>
                    <button
                      type="button"
                      aria-pressed={scanMode === "live_passive"}
                      onClick={() => setScanMode("live_passive")}
                      className={`h-9 rounded-full text-xs font-semibold transition-all ${
                        scanMode === "live_passive"
                          ? "bg-[#0038A8] text-white shadow-sm"
                          : "text-[#3B4C66] hover:text-[#0A1628]"
                      }`}
                    >
                      Live Passive
                    </button>
                  </div>
                </div>
              </div>

              {/* Navigation Links */}
              <nav aria-label="Mobile drawer navigation" className="flex-1 overflow-y-auto px-3 py-3">
                <ul className="space-y-1">
                  {NAV_LINKS.map((item) => {
                    const active =
                      item.href === "/" ? pathname === "/" : pathname.startsWith(item.href);
                    return (
                      <li key={item.href}>
                        <Link
                          href={item.href}
                          onClick={() => setMobileMenuOpen(false)}
                          aria-current={active ? "page" : undefined}
                          className={`flex min-h-[44px] items-center justify-between rounded-xl px-4 text-sm font-medium transition-colors ${
                            active
                              ? "bg-[#0038A8] text-white shadow-sm"
                              : "text-[#0A1628] hover:bg-[#F7F9FC]"
                          }`}
                        >
                          <span>{item.label}</span>
                          {active && (
                            <span className="h-1.5 w-1.5 rounded-full bg-white" />
                          )}
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </nav>

              {/* Drawer Footer Scan CTA */}
              <div className="border-t border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4">
                <button
                  type="button"
                  disabled={isScanning || !backendOnline}
                  onClick={() => {
                    setMobileMenuOpen(false);
                    void triggerScan();
                  }}
                  className={`flex h-11 w-full items-center justify-center gap-2 rounded-full text-xs font-semibold text-white transition-all disabled:opacity-50 ${
                    isScanning
                      ? "bg-[#FF4D2E] hover:bg-[#E03D20]"
                      : "bg-[#0038A8] hover:bg-[#002884]"
                  }`}
                >
                  {isScanning ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" />
                      Running Passive Scan…
                    </>
                  ) : (
                    <>
                      <Radio className="h-4 w-4" />
                      Run Passive Scan ({scanMode === "live_passive" ? "Live" : "Demo"})
                    </>
                  )}
                </button>
              </div>
            </motion.aside>
          </>
        )}
      </AnimatePresence>
    </>
  );
}
