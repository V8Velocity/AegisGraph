"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Plus, Minus, ArrowRight, ShieldAlert, ShieldCheck, Flame, Globe, AlertTriangle, RefreshCw, Search, RotateCcw } from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import {
  classifyDataSource,
  formatFixed,
  groupThirdPartyVendors,
  NOT_AVAILABLE,
} from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type { ThirdPartyVendor } from "@/types/aegis";

export default function SupplyChainPage() {
  const { loadingInit, backendOnline, selectedOrg, latestScan, scanMode, refreshToken, openEvidence } =
    useAegis();
  const [allVendors, setAllVendors] = useState<ThirdPartyVendor[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [tierFilter, setTierFilter] = useState("All");
  const [search, setSearch] = useState("");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);

  const hasActiveFilters = tierFilter !== "All" || search.trim().length > 0;
  const resetFilters = () => {
    setTierFilter("All");
    setSearch("");
  };

  const fetchSupplyChain = useCallback(async () => {
    if (!selectedOrg) {
      setAllVendors([]);
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      // Fetch full org list once so unique vendor & tier counts stay 100% consistent across filters and with Overview (/)
      const res = await aegisApi.listSupplyChain(selectedOrg.id);
      setAllVendors(res.items);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load supply-chain vendors.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrg]);

  useEffect(() => {
    void fetchSupplyChain();
  }, [fetchSupplyChain, refreshToken]);

  const allGrouped = useMemo(() => groupThirdPartyVendors(allVendors), [allVendors]);
  const groupedVendors = useMemo(() => {
    const q = search.trim().toLowerCase();
    return allGrouped.filter((g) => {
      if (tierFilter !== "All" && g.tier !== tierFilter) return false;
      if (!q) return true;
      return (
        g.vendor_name.toLowerCase().includes(q) ||
        g.category.toLowerCase().includes(q) ||
        g.endpoints.some((e) => e.domain.toLowerCase().includes(q)) ||
        g.impactedAssets.some((a) => a.toLowerCase().includes(q))
      );
    });
  }, [allGrouped, tierFilter, search]);

  const uniqueThirdCount = useMemo(
    () => allGrouped.filter((g) => g.tier === "3rd-Party").length,
    [allGrouped]
  );
  const uniqueFourthCount = useMemo(
    () => allGrouped.filter((g) => g.tier === "4th-Party").length,
    [allGrouped]
  );
  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  return (
    <div className="bg-white pb-16 pt-8">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-4 border-b border-[rgba(10,22,40,0.10)] pb-6 sm:flex-row sm:items-end">
          <div>
            <div className="flex flex-wrap items-center gap-2.5">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                04 · 3RD-PARTY &amp; 4TH-PARTY TRANSITIVE VENDORS
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px] lg:text-[36px]">
              Third-Party Supply Chain
            </h1>
          </div>
          <div className="flex flex-wrap items-center gap-5 font-mono text-xs text-[#3B4C66] tabular-nums">
            <span>
              TOTAL VENDORS: <strong className="text-[#0A1628]">{allGrouped.length}</strong>{" "}
              <span className="text-[11px] text-[#3B4C66]/80">({allVendors.length} endpoints)</span>
            </span>
            <span>
              3RD-PARTY: <strong className="text-[#0038A8]">{uniqueThirdCount}</strong>
            </span>
            <span>
              4TH-PARTY: <strong className="text-[#FF4D2E]">{uniqueFourthCount}</strong>
            </span>
          </div>
        </div>

        {loadingInit ? (
          <div className="mt-8 space-y-3">
            {[1, 2, 3, 4].map((k) => (
              <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
            ))}
          </div>
        ) : !backendOnline || !selectedOrg ? (
          <div className="mt-8">
            <EmptyStateBanner />
          </div>
        ) : (
          <>
            <div className="mt-6 flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-4">
              <div className="flex flex-wrap items-center gap-2">
                {["All", "3rd-Party", "4th-Party"].map((tier) => (
                  <button
                    key={tier}
                    type="button"
                    aria-pressed={tierFilter === tier}
                    onClick={() => setTierFilter(tier)}
                    className={`inline-flex h-8 items-center rounded-full px-3.5 text-xs font-medium transition-all duration-200 ${
                      tierFilter === tier
                        ? tier === "4th-Party"
                          ? "bg-[#FF4D2E] text-white"
                          : "bg-[#0038A8] text-white"
                        : "border border-[rgba(10,22,40,0.10)] bg-white text-[#3B4C66] hover:border-[#0038A8]/30 hover:text-[#0A1628]"
                    }`}
                  >
                    {tier}
                  </button>
                ))}
              </div>

              <div className="flex flex-wrap items-center gap-3">
                <div className="relative">
                  <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#3B4C66]" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Search vendor, domain, asset..."
                    aria-label="Search third-party vendors, domains, or impacted assets"
                    className="h-9 w-56 rounded-full border border-[rgba(10,22,40,0.14)] bg-white pl-9 pr-4 text-xs text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15"
                  />
                </div>

                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-8 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] hover:border-[#0038A8] hover:text-[#0038A8]"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset
                  </button>
                )}

                <p className="hidden text-xs text-[#3B4C66] md:block">
                  High-risk (&gt;= 60) in <strong className="text-[#D9381E]">Coral</strong>
                </p>
              </div>
            </div>

            {errorMsg && (
              <div className="mt-6 flex items-center justify-between gap-3 rounded-2xl border border-[#FF4D2E]/30 bg-[#FFF1EE] px-5 py-3.5 text-sm text-[#0A1628]">
                <span className="flex items-center gap-2">
                  <AlertTriangle className="h-4 w-4 text-[#FF4D2E]" />
                  {errorMsg}
                </span>
                <button
                  type="button"
                  onClick={() => void fetchSupplyChain()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm hover:bg-[#FF4D2E] hover:text-white"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
              </div>
            )}

            {loading ? (
              <div className="mt-8 space-y-3">
                {[1, 2, 3, 4].map((k) => (
                  <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
                ))}
              </div>
            ) : groupedVendors.length === 0 ? (
              <div className="py-14 text-center">
                <p className="font-mono text-xs text-[#3B4C66]">
                  No supply-chain dependencies match the current filters.
                </p>
                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="mt-3 inline-flex h-8 items-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] px-3.5 text-xs font-medium text-[#0038A8] hover:border-[#0038A8]"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset Filters
                  </button>
                )}
              </div>
            ) : (
              <div className="mt-6 divide-y divide-[rgba(10,22,40,0.10)] border-y border-[rgba(10,22,40,0.10)]">
                {groupedVendors.map((group) => {
                  const isOpen = expandedKey === group.key;
                  const isHighRisk = group.maxRiskScore >= 60;
                  const extraEndpointCount = group.endpoints.length - 1;

                  return (
                    <div key={group.key} className="ui-row-interactive -mx-4 rounded-xl px-4 py-3.5">
                      <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedKey(isOpen ? null : group.key)}
                          className="flex flex-1 items-start gap-3 text-left"
                        >
                          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors duration-200 hover:border-[#0038A8]">
                            {isOpen ? (
                              <Minus className="h-3.5 w-3.5" />
                            ) : (
                              <Plus className="h-3.5 w-3.5" />
                            )}
                          </span>

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="font-display text-[15px] font-semibold text-[#0A1628]">
                                {group.vendor_name}
                              </span>
                              <span
                                className={`inline-flex h-6 items-center rounded-full px-2.5 font-mono text-[10px] font-semibold uppercase ${
                                  group.tier === "4th-Party"
                                    ? "bg-[#FFF1EE] text-[#D9381E]"
                                    : "bg-[#0038A8]/10 text-[#0038A8]"
                                }`}
                              >
                                {group.tier}
                              </span>
                              <span className="inline-flex h-6 items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-white px-2.5 font-mono text-[10px] text-[#3B4C66]">
                                {group.category}
                              </span>
                              {group.endpoints.length > 1 && (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-[#F7F9FC] px-2.5 font-mono text-[10px] font-semibold text-[#0A1628] ring-1 ring-[rgba(10,22,40,0.10)]">
                                  <Globe className="h-3 w-3 text-[#0038A8]" />
                                  {group.endpoints.length} endpoints
                                </span>
                              )}
                              {group.missingSri ? (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-[#FF4D2E] px-2.5 font-mono text-[10px] font-semibold text-white">
                                  <ShieldAlert className="h-3 w-3" />
                                  MISSING SRI
                                </span>
                              ) : group.scriptTags.length > 0 ? (
                                <span className="inline-flex h-6 items-center gap-1 rounded-full bg-[#F7F9FC] px-2.5 font-mono text-[10px] text-[#0038A8]">
                                  <ShieldCheck className="h-3 w-3" />
                                  SRI PINNED
                                </span>
                              ) : null}
                              {group.permissiveCsp && (
                                <span className="inline-flex h-6 items-center rounded-full bg-[#FFF1EE] px-2.5 font-mono text-[10px] font-semibold text-[#D9381E]">
                                  PERMISSIVE CSP
                                </span>
                              )}
                            </div>
                            <p className="mt-1 break-words font-mono text-xs text-[#3B4C66]">
                              {group.primaryVendor.domain}
                              {extraEndpointCount > 0 ? ` (+${extraEndpointCount} more)` : ""} ·
                              Impacts {group.impactedAssets.length} bank asset(s):{" "}
                              {group.impactedAssets.length > 0
                                ? group.impactedAssets.slice(0, 3).join(", ")
                                : NOT_AVAILABLE}
                              {group.impactedAssets.length > 3
                                ? ` +${group.impactedAssets.length - 3} more`
                                : ""}
                            </p>
                          </div>
                        </button>

                        <div className="flex flex-wrap items-center gap-2.5 pl-0 sm:gap-3 sm:pl-11 lg:pl-0">
                          <div className="mr-1 text-right tabular-nums">
                            <p className="font-mono text-[9px] uppercase text-[#3B4C66]">RISK</p>
                            <p
                              className={`font-display text-lg font-bold ${
                                isHighRisk ? "text-[#FF4D2E]" : "text-[#0038A8]"
                              }`}
                            >
                              {formatFixed(group.maxRiskScore, 0)}
                            </p>
                          </div>

                          <Link
                            href={`/graph?simulate=${encodeURIComponent(group.primaryVendor.domain)}`}
                            className={`inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-full px-4 text-xs font-semibold transition-all duration-200 active:scale-[0.98] ${
                              isHighRisk
                                ? "bg-[#FF4D2E] text-white hover:bg-[#E03D20] hover:shadow-sm"
                                : "border border-slate-200 bg-white text-slate-700 hover:border-[#FF4D2E] hover:text-[#FF4D2E]"
                            }`}
                          >
                            <Flame className="h-3.5 w-3.5" />
                            Simulate Breach
                            <ArrowRight className="h-3 w-3" />
                          </Link>

                          <button
                            type="button"
                            onClick={() =>
                              openEvidence({
                                title: `${group.vendor_name} (${group.primaryVendor.domain})`,
                                subtitle: `${group.tier} · ${group.category} · ${group.endpoints.length} endpoint(s)`,
                                badge: group.tier,
                                badgeTone: isHighRisk ? "coral" : "cobalt",
                                summary: `${group.vendor_name} (${group.tier} ${group.category}) observed across ${group.endpoints.length} external endpoint(s) affecting ${group.impactedAssets.length} bank asset(s).`,
                                severity: isHighRisk ? "High" : "Medium / Low",
                                priority: `Peak Risk ${formatFixed(group.maxRiskScore, 0)} / 100`,
                                evidenceSource:
                                  "Passive HTML Script / CSP / DNS CNAME Supply-Chain Mapper",
                                provenanceKind: "deterministic_rule",
                                provenanceNote:
                                  "Mapped deterministically from observed HTML tags, CSP directives, DNS CNAME/MX/SPF records, and TLS issuers.",
                                observations: group.endpoints.map((ep) => {
                                  const epAssets =
                                    (ep.evidence_json?.impacted_bank_assets as string[]) || [];
                                  return {
                                    label: ep.domain,
                                    detail:
                                      epAssets.length > 0
                                        ? `Impacts: ${epAssets.join(", ")}`
                                        : "Observed external dependency",
                                    source: `Risk ${formatFixed(ep.risk_score, 0)}`,
                                  };
                                }),
                                codeSnippet: group.scriptTags[0]?.html_tag,
                                codeMeta: group.scriptTags[0]?.asset
                                  ? `Observed HTML <script> tag on ${group.scriptTags[0].asset}`
                                  : undefined,
                                classificationExplanation: `Classified as ${group.tier} (${group.category}) with ${group.riskFactors.length} observed supply-chain risk factor(s).`,
                                scoreBreakdownItems: group.riskFactors.map((rf) => ({
                                  label: rf.code,
                                  value: `+${rf.points} pts`,
                                  detail: rf.detail,
                                  tone:
                                    rf.severity === "Critical" || rf.severity === "High"
                                      ? "coral"
                                      : "cobalt",
                                })),
                                remediation: group.missingSri
                                  ? `Pin cryptographic Subresource Integrity (integrity="sha384-...") on script tags loading ${group.vendor_name} and restrict CSP script-src directives.`
                                  : `Review vendor trust boundary and DNS/CSP policies referencing ${group.vendor_name}.`,
                                lastUpdated: group.primaryVendor.last_seen,
                                humanReviewStatus:
                                  "Not yet reviewed (automated supply-chain mapping)",
                                json: {
                                  endpoints: group.endpoints.map((e) => ({
                                    domain: e.domain,
                                    risk_score: e.risk_score,
                                    impacted_bank_assets:
                                      (e.evidence_json?.impacted_bank_assets as string[]) || [],
                                  })),
                                  risk_factors: group.riskFactors,
                                  primary_evidence: group.primaryVendor.evidence_json,
                                },
                              })
                            }
                            className="inline-flex h-9 items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8]"
                          >
                            Evidence
                          </button>
                        </div>
                      </div>

                      {isOpen && (
                        <div className="mt-4 space-y-3 pl-11">
                          {/* Individual Observed Domains / CNAME Endpoints */}
                          <div className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-4">
                            <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              Observed Vendor Endpoints / CNAMEs ({group.endpoints.length})
                            </p>
                            <div className="mt-2.5 divide-y divide-[rgba(10,22,40,0.08)]">
                              {group.endpoints.map((ep) => {
                                const epAssets =
                                  (ep.evidence_json?.impacted_bank_assets as string[]) || [];
                                return (
                                  <div
                                    key={ep.id}
                                    className="flex flex-wrap items-center justify-between gap-2 py-2 font-mono text-[11px]"
                                  >
                                    <div className="min-w-0">
                                      <span className="font-semibold text-[#0A1628]">
                                        {ep.domain}
                                      </span>
                                      <span className="ml-2 text-[#4A5B75]">
                                        ({epAssets.length} asset{epAssets.length === 1 ? "" : "s"}:{" "}
                                        {epAssets.length > 0 ? epAssets.join(", ") : NOT_AVAILABLE})
                                      </span>
                                    </div>
                                    <div className="flex items-center gap-3">
                                      <span
                                        className={
                                          ep.risk_score >= 60
                                            ? "font-semibold text-[#FF4D2E]"
                                            : "text-[#3B4C66]"
                                        }
                                      >
                                        Risk {formatFixed(ep.risk_score, 0)}
                                      </span>
                                      <Link
                                        href={`/graph?simulate=${encodeURIComponent(ep.domain)}`}
                                        className="text-[#0038A8] hover:text-[#FF4D2E] hover:underline"
                                      >
                                        Simulate -&gt;
                                      </Link>
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          </div>

                          {group.riskFactors.length > 0 && (
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                              {group.riskFactors.map((rf, idx) => (
                                <div
                                  key={idx}
                                  className="rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-3.5"
                                >
                                  <div className="flex items-center justify-between font-mono text-[10px]">
                                    <span className="font-semibold text-[#0038A8]">{rf.code}</span>
                                    <span className="font-semibold text-[#FF4D2E]">
                                      +{rf.points} PTS ({rf.severity})
                                    </span>
                                  </div>
                                  <p className="mt-1.5 text-xs leading-relaxed text-[#0A1628]">
                                    {rf.detail}
                                  </p>
                                </div>
                              ))}
                            </div>
                          )}

                          {group.scriptTags[0]?.html_tag && (
                            <div className="overflow-x-auto rounded-xl bg-[#0A1628] p-3.5 font-mono text-xs text-[#E2ECFF]">
                              <p className="mb-1 text-[10px] text-[#B8CCF0]">
                                CAPTURED HTML SCRIPT TAG ({group.scriptTags[0].asset}):
                              </p>
                              <code className="break-all">{group.scriptTags[0].html_tag}</code>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
