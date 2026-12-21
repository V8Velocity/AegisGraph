"use client";

import React, { useCallback, useEffect, useMemo, useState } from "react";
import { Plus, Minus, Search, FileCode2, AlertTriangle, RefreshCw, RotateCcw, Layers } from "lucide-react";
import { useAegis } from "@/context/AegisContext";
import { aegisApi } from "@/lib/api";
import {
  classifyDataSource,
  formatPercent,
  formatText,
  groupApiEndpoints,
  NOT_AVAILABLE,
} from "@/lib/formatters";
import { DataSourceBadge } from "@/components/DataSourceBadge";
import { EmptyStateBanner } from "@/components/EmptyStateBanner";
import type { APIItem } from "@/types/aegis";

const PROTOCOLS = ["All", "REST", "GraphQL", "SOAP"];
const AUTH_OPTIONS = [
  "All",
  "OAuth2/Bearer",
  "API Key",
  "Session Cookie",
  "Basic",
  "None/Unauthenticated",
  "Unknown",
];

export default function ApisPage() {
  const { loadingInit, backendOnline, selectedOrg, latestScan, scanMode, refreshToken, openEvidence } =
    useAegis();
  const [items, setItems] = useState<APIItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [protocol, setProtocol] = useState("All");
  const [shadowOnly, setShadowOnly] = useState(false);
  const [authFilter, setAuthFilter] = useState("All");
  const [exposureFilter, setExposureFilter] = useState("All");
  const [search, setSearch] = useState("");
  const [expandedKey, setExpandedKey] = useState<string | null>(null);

  const hasActiveFilters =
    protocol !== "All" ||
    shadowOnly ||
    authFilter !== "All" ||
    exposureFilter !== "All" ||
    search.trim().length > 0;

  const resetFilters = () => {
    setProtocol("All");
    setShadowOnly(false);
    setAuthFilter("All");
    setExposureFilter("All");
    setSearch("");
  };

  const fetchApis = useCallback(async () => {
    if (!selectedOrg) {
      setItems([]);
      setErrorMsg(null);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await aegisApi.listApis({
        org_id: selectedOrg.id,
        protocol: protocol === "All" ? undefined : protocol,
        is_shadow_api: shadowOnly ? true : undefined,
        auth_mechanism: authFilter === "All" ? undefined : authFilter,
        exposure_level: exposureFilter === "All" ? undefined : exposureFilter,
        search: search.trim() || undefined,
        limit: 200,
      });
      setItems(res.items);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load API inventory.");
    } finally {
      setLoading(false);
    }
  }, [selectedOrg, protocol, shadowOnly, authFilter, exposureFilter, search]);

  useEffect(() => {
    void fetchApis();
  }, [fetchApis, refreshToken]);

  const groupedApis = useMemo(() => groupApiEndpoints(items), [items]);
  const stats = useMemo(() => {
    return {
      unique: groupedApis.length,
      raw: items.length,
      shadow: groupedApis.filter((g) => g.primary.is_shadow_api).length,
      leaked: groupedApis.filter((g) => g.primary.exposure_level === "Internal-Leaked").length,
      documented: groupedApis.filter((g) => g.primary.is_documented).length,
    };
  }, [groupedApis, items.length]);

  const dataSource = useMemo(
    () => classifyDataSource(selectedOrg, latestScan, scanMode),
    [selectedOrg, latestScan, scanMode]
  );

  return (
    <div className="bg-white pb-16 pt-8">
      <div className="mx-auto max-w-[1360px] px-4 sm:px-6 lg:px-8">
        <div className="flex flex-col justify-between gap-3 border-b border-[rgba(10,22,40,0.10)] pb-5 sm:flex-row sm:items-end">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <p className="font-mono text-[11px] uppercase tracking-[0.14em] text-[#0038A8]">
                02 · JS BUNDLE AST FORENSICS &amp; CSP INVENTORY
              </p>
              <DataSourceBadge source={dataSource} />
            </div>
            <h1 className="mt-1.5 font-display text-2xl font-semibold tracking-[-0.025em] text-[#0A1628] sm:text-[32px] lg:text-[36px]">
              API &amp; Shadow API Inventory
            </h1>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 font-mono text-xs text-[#3B4C66] tabular-nums">
            <span>
              {hasActiveFilters ? "SHOWING:" : "UNIQUE APIS:"}{" "}
              <strong className="text-[#0A1628]">{stats.unique}</strong>{" "}
              {stats.raw > stats.unique && (
                <span className="text-[11px] text-[#3B4C66]/80">({stats.raw} obs)</span>
              )}
            </span>
            <span>SHADOW: <strong className="text-[#FF4D2E]">{stats.shadow}</strong></span>
            <span>INTERNAL-LEAKED: <strong className="text-[#FF4D2E]">{stats.leaked}</strong></span>
            <span>OPENAPI DOC: <strong className="text-[#0038A8]">{stats.documented}</strong></span>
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
            {/* Filter Controls */}
            <div className="mt-6 flex flex-col gap-3 rounded-2xl border border-[rgba(10,22,40,0.10)] bg-[#F7F9FC] p-3.5 sm:p-4 xl:flex-row xl:items-center xl:justify-between">
              <div className="flex flex-col gap-2.5 sm:flex-row sm:flex-wrap sm:items-center">
                <div className="flex flex-nowrap items-center gap-2 overflow-x-auto no-scrollbar -mx-1 px-1 pb-1 sm:flex-wrap sm:overflow-visible sm:pb-0">
                  {PROTOCOLS.map((p) => (
                    <button
                      key={p}
                      type="button"
                      aria-pressed={protocol === p}
                      onClick={() => setProtocol(p)}
                      className={`inline-flex h-8 shrink-0 items-center whitespace-nowrap rounded-full px-3.5 text-xs font-medium transition-all duration-200 ${
                        protocol === p
                          ? "bg-[#0038A8] text-white"
                          : "border border-[rgba(10,22,40,0.10)] bg-white text-[#3B4C66] hover:border-[#0038A8]/30 hover:text-[#0A1628]"
                      }`}
                    >
                      {p}
                    </button>
                  ))}
                </div>

                <label className="inline-flex cursor-pointer items-center gap-2 text-xs font-medium text-[#0A1628] sm:ml-1">
                  <input
                    type="checkbox"
                    checked={shadowOnly}
                    onChange={(e) => setShadowOnly(e.target.checked)}
                    className="h-4 w-4 accent-[#FF4D2E]"
                  />
                  Shadow APIs Only
                </label>
              </div>

              <div className="flex w-full flex-col gap-2 sm:w-auto sm:flex-row sm:flex-wrap sm:items-center">
                <select
                  value={authFilter}
                  onChange={(e) => setAuthFilter(e.target.value)}
                  aria-label="Filter APIs by authentication mechanism"
                  className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9 sm:w-auto"
                >
                  {AUTH_OPTIONS.map((a) => (
                    <option key={a} value={a}>
                      Auth: {a}
                    </option>
                  ))}
                </select>

                <select
                  value={exposureFilter}
                  onChange={(e) => setExposureFilter(e.target.value)}
                  aria-label="Filter APIs by exposure level"
                  className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3.5 text-xs font-medium text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9 sm:w-auto"
                >
                  {["All", "Internal-Leaked", "Partner", "Public"].map((e) => (
                    <option key={e} value={e}>
                      Exposure: {e}
                    </option>
                  ))}
                </select>

                <div className="relative w-full sm:w-48">
                  <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#3B4C66]" />
                  <input
                    type="text"
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                    placeholder="Filter endpoint..."
                    aria-label="Search API endpoints"
                    className="h-10 w-full rounded-full border border-[rgba(10,22,40,0.14)] bg-white pl-9 pr-4 text-xs text-[#0A1628] transition-colors duration-200 focus:border-[#0038A8] focus:outline-none focus:ring-2 focus:ring-[#0038A8]/15 sm:h-9"
                  />
                </div>

                {hasActiveFilters && (
                  <button
                    type="button"
                    onClick={resetFilters}
                    className="inline-flex h-10 w-full items-center justify-center gap-1.5 rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-3 text-xs font-medium text-[#0A1628] hover:border-[#0038A8] hover:text-[#0038A8] sm:h-9 sm:w-auto"
                  >
                    <RotateCcw className="h-3 w-3" />
                    Reset
                  </button>
                )}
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
                  onClick={() => void fetchApis()}
                  className="inline-flex h-8 items-center gap-1.5 rounded-full bg-white px-3 text-xs font-semibold text-[#D9381E] shadow-sm hover:bg-[#FF4D2E] hover:text-white"
                >
                  <RefreshCw className="h-3 w-3" />
                  Retry
                </button>
              </div>
            )}

            {/* Hairline Expandable Rows with Highlighted JS Code Snippet */}
            {loading ? (
              <div className="mt-8 space-y-3">
                {[1, 2, 3, 4].map((k) => (
                  <div key={k} className="h-16 animate-pulse rounded-xl bg-[#F7F9FC]" />
                ))}
              </div>
            ) : groupedApis.length === 0 ? (
              <div className="py-14 text-center">
                <p className="font-mono text-xs text-[#3B4C66]">
                  No API endpoints match these filters.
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
                {groupedApis.map((group) => {
                  const api = group.primary;
                  const isOpen = expandedKey === group.key;
                  const codeSnippet = String(api.evidence_json?.code_snippet || "");
                  const scriptUrl = String(
                    api.evidence_json?.script_url ||
                      api.evidence_json?.spec_url ||
                      api.evidence_json?.source_url ||
                      ""
                  );
                  const lineNo = api.evidence_json?.line_number;
                  const isLeaked = api.exposure_level === "Internal-Leaked";
                  const multiSource = group.records.length > 1;

                  return (
                    <div key={group.key} className="ui-row-interactive rounded-xl px-1 py-4 sm:-mx-4 sm:px-4 sm:py-3.5">
                      <div className="flex flex-col gap-3 md:flex-row md:items-center md:justify-between">
                        <button
                          type="button"
                          aria-expanded={isOpen}
                          onClick={() => setExpandedKey(isOpen ? null : group.key)}
                          className="flex min-w-0 flex-1 items-start gap-3 text-left"
                        >
                          <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full border border-[rgba(10,22,40,0.12)] bg-white text-[#0A1628] transition-colors duration-200 hover:border-[#0038A8]">
                            {isOpen ? <Minus className="h-3.5 w-3.5" /> : <Plus className="h-3.5 w-3.5" />}
                          </span>

                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-1.5 sm:gap-2">
                              <span className="inline-flex h-6 items-center rounded-full bg-[#0038A8]/10 px-2.5 font-mono text-[10px] font-semibold text-[#0038A8]">
                                {api.protocol}
                              </span>
                              {api.is_shadow_api && (
                                <span className="inline-flex h-6 items-center rounded-full bg-[#FF4D2E] px-2.5 font-mono text-[10px] font-semibold uppercase text-white">
                                  SHADOW API
                                </span>
                              )}
                              {isLeaked && (
                                <span className="inline-flex h-6 items-center rounded-full bg-[#FFF1EE] px-2.5 font-mono text-[10px] font-semibold uppercase text-[#D9381E]">
                                  INTERNAL-LEAKED
                                </span>
                              )}
                              {group.discoverySources.map((src) => (
                                <span
                                  key={src}
                                  className="inline-flex h-6 items-center rounded-full border border-[rgba(10,22,40,0.10)] bg-white px-2.5 font-mono text-[10px] text-[#3B4C66]"
                                >
                                  {src}
                                </span>
                              ))}
                              {multiSource && (
                                <span
                                  title={`Grouped from ${group.records.length} stored passive observations — expand to inspect all original evidence records.`}
                                  className="inline-flex h-6 items-center gap-1 rounded-full bg-[#F7F9FC] px-2.5 font-mono text-[10px] font-semibold text-[#0038A8] ring-1 ring-[#0038A8]/20"
                                >
                                  <Layers className="h-3 w-3" />
                                  {group.records.length} observations
                                </span>
                              )}
                            </div>
                            <p className="mt-1.5 break-all font-mono text-xs font-medium text-[#0A1628]">
                              {api.endpoint_url}
                            </p>
                            <p className="mt-0.5 font-mono text-xs text-[#3B4C66]">
                              Auth: {formatText(api.auth_mechanism)} · Version: {formatText(api.api_version, NOT_AVAILABLE)} ·
                              Exposure: {formatText(api.exposure_level)}
                            </p>
                          </div>
                        </button>

                        <div className="flex shrink-0 items-center justify-between gap-3 border-t border-[rgba(10,22,40,0.06)] pt-2.5 md:justify-end md:gap-4 md:border-t-0 md:pt-0">
                          <span className="font-mono text-xs font-semibold text-[#0038A8] tabular-nums">
                            {formatPercent(group.maxConfidence, { isRatio: true, decimals: 0 })} CONF
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              openEvidence({
                                title: api.endpoint_url,
                                subtitle: `${api.protocol} · ${group.discoverySources.join(", ")}${
                                  multiSource ? ` · ${group.records.length} observations` : ""
                                }`,
                                badge: api.is_shadow_api ? "SHADOW API" : "DOCUMENTED",
                                badgeTone: api.is_shadow_api ? "coral" : "cobalt",
                                findingType: "SHADOW_ASSET",
                                findingId: api.id,
                                summary: formatText(
                                  api.evidence_json?.summary,
                                  `${api.protocol} endpoint discovered passively via ${group.discoverySources.join(", ")}.`
                                ),
                                severity: isLeaked
                                  ? "High (Internal-Leaked)"
                                  : api.is_shadow_api
                                    ? "Medium (Shadow API)"
                                    : "Low (Documented)",
                                priority: `${api.protocol} · ${api.exposure_level}`,
                                confidence: group.maxConfidence,
                                evidenceSource: `Passive API Discovery (${group.discoverySources.join(", ")})`,
                                provenanceKind: "deterministic_rule",
                                provenanceNote:
                                  "Extracted deterministically from public OpenAPI specs, JS bundle AST patterns, or CSP headers.",
                                observations: [
                                  {
                                    label: "Authentication Mechanism",
                                    detail: formatText(api.auth_mechanism),
                                  },
                                  {
                                    label: "Exposure Level & Version",
                                    detail: `${formatText(api.exposure_level)} · Version: ${formatText(api.api_version, NOT_AVAILABLE)}`,
                                  },
                                  ...group.records.map((rec, idx) => {
                                    const recSrc = String(
                                      rec.evidence_json?.script_url ||
                                        rec.evidence_json?.spec_url ||
                                        rec.evidence_json?.source_url ||
                                        rec.evidence_json?.origin_hostname ||
                                        `Asset ${rec.asset_id.slice(0, 8)}`
                                    );
                                    const recLine = rec.evidence_json?.line_number;
                                    const recSummary = String(rec.evidence_json?.summary || "");
                                    return {
                                      label: multiSource
                                        ? `Evidence Observation #${idx + 1} (${rec.discovery_source})`
                                        : `Observed Artifact Source (${rec.discovery_source})`,
                                      detail: recSummary
                                        ? `${recSrc}${recLine ? ` (line ${String(recLine)})` : ""} — ${recSummary}`
                                        : `${recSrc}${recLine ? ` (line ${String(recLine)})` : ""}`,
                                      source: `${formatPercent(rec.confidence_score, { isRatio: true, decimals: 0 })} conf`,
                                    };
                                  }),
                                ],
                                codeSnippet:
                                  codeSnippet || String(api.evidence_json?.raw_header_excerpt || ""),
                                codeMeta: scriptUrl
                                  ? `${scriptUrl}${lineNo ? ` : line ${lineNo}` : ""}`
                                  : api.discovery_source,
                                classificationExplanation: api.is_shadow_api
                                  ? `Flagged as an undocumented Shadow API because it was observed via ${group.discoverySources.join(", ")} without a matching published OpenAPI/Swagger specification.`
                                  : `Corroborated against a published API specification (${group.discoverySources.join(", ")}).`,
                                remediation: isLeaked
                                  ? `Remove references to internal/non-prod API endpoint ${api.endpoint_url} from public frontend bundles and restrict network access.`
                                  : api.is_shadow_api
                                    ? `Register ${api.endpoint_url} in the bank API gateway/OpenAPI catalog and verify authentication enforcement (${formatText(api.auth_mechanism)}).`
                                    : undefined,
                                lastUpdated: group.latestSeen,
                                humanReviewStatus: api.is_shadow_api
                                  ? "Pending API catalog review"
                                  : "Matched against published specification",
                                json: multiSource
                                  ? {
                                      grouped_observation_count: group.records.length,
                                      observations: group.records.map((r) => ({
                                        id: r.id,
                                        asset_id: r.asset_id,
                                        discovery_source: r.discovery_source,
                                        confidence_score: r.confidence_score,
                                        evidence: r.evidence_json,
                                      })),
                                    }
                                  : api.evidence_json,
                              })
                            }
                            className="inline-flex min-h-[40px] items-center rounded-full border border-[rgba(10,22,40,0.14)] bg-white px-4 text-xs font-medium text-[#0A1628] transition-all duration-200 hover:border-[#0038A8] hover:text-[#0038A8] md:h-9 md:min-h-0 md:px-3.5"
                          >
                            Evidence
                          </button>
                        </div>
                      </div>

                      {isOpen && (
                        <div className="mt-4 space-y-3 pl-0 md:pl-11">
                          {multiSource && (
                            <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[#0038A8]">
                              All Preserved Evidence Sources ({group.records.length} original records)
                            </p>
                          )}

                          {group.records.map((rec, recIdx) => {
                            const recSnippet = String(rec.evidence_json?.code_snippet || "");
                            const recHeader = String(rec.evidence_json?.raw_header_excerpt || "");
                            const recUrl = String(
                              rec.evidence_json?.script_url ||
                                rec.evidence_json?.spec_url ||
                                rec.evidence_json?.source_url ||
                                ""
                            );
                            const recLine = rec.evidence_json?.line_number;

                            return (
                              <div
                                key={rec.id}
                                className="space-y-2 rounded-xl border border-[rgba(10,22,40,0.08)] bg-[#F7F9FC] p-3.5"
                              >
                                <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                                  <span className="font-semibold uppercase text-[#0038A8]">
                                    {multiSource ? `Source #${recIdx + 1} · ` : ""}
                                    {rec.discovery_source}
                                  </span>
                                  <span className="text-[#3B4C66]">
                                    Confidence:{" "}
                                    {formatPercent(rec.confidence_score, {
                                      isRatio: true,
                                      decimals: 0,
                                    })}
                                  </span>
                                </div>

                                {Boolean(rec.evidence_json?.summary) && (
                                  <p className="text-xs leading-relaxed text-[#0A1628]">
                                    {String(rec.evidence_json.summary)}
                                  </p>
                                )}

                                {(recSnippet || recHeader) && (
                                  <div className="rounded-xl border border-[rgba(10,22,40,0.12)] bg-[#0A1628] p-3.5 text-white">
                                    <div className="mb-2 flex items-center justify-between gap-2 font-mono text-[11px] text-[#B8CCF0]">
                                      <span className="flex items-center gap-2 truncate">
                                        <FileCode2 className="h-3.5 w-3.5 shrink-0 text-[#FF4D2E]" />
                                        {recUrl ||
                                          `CSP Directive: ${String(rec.evidence_json?.csp_directive || "header")}`}
                                      </span>
                                      {recLine ? (
                                        <span className="shrink-0 rounded-full bg-[#FF4D2E]/20 px-2 py-0.5 text-[10px] text-[#FF4D2E]">
                                          LINE {String(recLine)}
                                        </span>
                                      ) : null}
                                    </div>
                                    <pre className="overflow-x-auto whitespace-pre-wrap break-all font-mono text-xs leading-relaxed text-[#E2ECFF]">
                                      {recSnippet || recHeader}
                                    </pre>
                                  </div>
                                )}
                              </div>
                            );
                          })}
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
