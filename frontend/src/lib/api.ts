import type {
  AegisRole,
  APIListResponse,
  AssetListResponse,
  AttackGraphResponse,
  AuditLogListResponse,
  BreachSimulationResponse,
  DriftTimelineResponse,
  EnvironmentSummaryResponse,
  EvaluationBenchmarkResponse,
  FindingType,
  HealthResponse,
  ITSMPreviewResponse,
  Organization,
  OSSComponentListResponse,
  OwnerTeam,
  PrioritizedRiskListResponse,
  RemediationTicketItem,
  RemediationTicketListResponse,
  ScanMode,
  ScanRecord,
  TechnologyListResponse,
  ThirdPartyListResponse,
  ThreatIntelLeadItem,
  ThreatIntelListResponse,
  ThreatIntelVerificationStatus,
  TicketStatus,
  TriageFunnelResponse,
  VulnerabilityListResponse,
} from "@/types/aegis";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL?.replace(/\/$/, "") || "http://localhost:8000";

let activeActorRole: AegisRole = "SECURITY_ADMIN";

export function setApiActorRole(role: AegisRole) {
  activeActorRole = role;
}

export function getApiActorRole(): AegisRole {
  return activeActorRole;
}

function buildQuery(params: Record<string, string | number | boolean | undefined | null>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== "") {
      qs.set(k, String(v));
    }
  }
  const str = qs.toString();
  return str ? `?${str}` : "";
}

async function parseErrorResponse(res: Response): Promise<string> {
  let message = `HTTP ${res.status}`;
  try {
    const body = await res.json();
    if (typeof body?.detail === "string") {
      message = body.detail;
    } else if (body?.detail?.reason) {
      message = `${body.detail.error || "GUARDRAIL"}: ${body.detail.reason}`;
    }
  } catch {
    // keep status text
  }
  return message;
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    headers: {
      "Content-Type": "application/json",
      "X-Aegis-Role": activeActorRole,
      ...(init?.headers || {}),
    },
    cache: "no-store",
  });

  if (!res.ok) {
    throw new Error(await parseErrorResponse(res));
  }

  return res.json() as Promise<T>;
}

export const aegisApi = {
  health: () => request<HealthResponse>("/health"),

  listOrganizations: () => request<Organization[]>("/api/v1/organizations"),

  createOrganization: (payload: {
    name: string;
    primary_domains: string[];
    allowed_scope: string[];
    known_inventory?: string[];
    expected_tls_orgs?: string[];
    brand_favicon_hashes?: string[];
  }) =>
    request<Organization>("/api/v1/organizations", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listScans: (orgId?: string) =>
    request<ScanRecord[]>(`/api/v1/scans${buildQuery({ org_id: orgId, limit: 25 })}`),

  startScan: (payload: {
    org_id: string;
    mode: ScanMode;
    target_domains?: string[];
    snapshot_variant?: string | null;
  }) =>
    request<ScanRecord>("/api/v1/scans/start", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listAssets: (params: {
    org_id?: string;
    is_shadow?: boolean;
    min_confidence?: number;
    asset_type?: string;
    environment?: string;
    is_exposed_non_prod?: boolean;
    search?: string;
    limit?: number;
  }) => request<AssetListResponse>(`/api/v1/assets${buildQuery(params)}`),

  getEnvironmentsSummary: (orgId?: string) =>
    request<EnvironmentSummaryResponse>(
      `/api/v1/environments/summary${buildQuery({ org_id: orgId })}`
    ),

  listApis: (params: {
    org_id?: string;
    protocol?: string;
    is_shadow_api?: boolean;
    is_documented?: boolean;
    auth_mechanism?: string;
    exposure_level?: string;
    discovery_source?: string;
    search?: string;
    limit?: number;
  }) => request<APIListResponse>(`/api/v1/apis${buildQuery(params)}`),

  listTechnologies: (params: {
    org_id?: string;
    asset_id?: string;
    category?: string;
    product_name?: string;
    version_changed?: boolean;
    limit?: number;
  }) => request<TechnologyListResponse>(`/api/v1/technologies${buildQuery(params)}`),

  listVulnerabilities: (params: {
    org_id?: string;
    asset_id?: string;
    ai_verdict?: string;
    is_cisa_kev?: boolean;
    min_epss?: number;
    min_cvss?: number;
    cve_id?: string;
    limit?: number;
  }) => request<VulnerabilityListResponse>(`/api/v1/vulnerabilities${buildQuery(params)}`),

  getTriageFunnel: (scanId: string) =>
    request<TriageFunnelResponse>(`/api/v1/vulnerabilities/triage-funnel/${scanId}`),

  getAttackGraph: (orgId: string) =>
    request<AttackGraphResponse>(`/api/v1/graph/${orgId}`),

  simulateBreach: (orgId: string, vendorOrNodeId: string) =>
    request<BreachSimulationResponse>(`/api/v1/graph/${orgId}/simulate-breach`, {
      method: "POST",
      body: JSON.stringify({ vendor_or_node_id: vendorOrNodeId }),
    }),

  listSupplyChain: (
    orgId: string,
    params: { tier?: string; category?: string; min_risk?: number } = {}
  ) =>
    request<ThirdPartyListResponse>(
      `/api/v1/graph/${orgId}/supply-chain${buildQuery(params)}`
    ),

  getPrioritizedRisks: (params: {
    org_id?: string;
    risk_type?: string;
    min_score?: number;
    include_false_positives?: boolean;
    limit?: number;
  }) => request<PrioritizedRiskListResponse>(`/api/v1/risk/prioritized${buildQuery(params)}`),

  getDriftTimeline: (
    orgId: string,
    params: { event_type?: string; severity?: string; scan_id?: string; limit?: number } = {}
  ) => request<DriftTimelineResponse>(`/api/v1/drift/${orgId}${buildQuery(params)}`),

  triggerDriftDiff: (orgId: string) =>
    request<DriftTimelineResponse>(`/api/v1/drift/${orgId}/diff`, {
      method: "POST",
      body: JSON.stringify({}),
    }),

  listThreatIntel: (params: {
    org_id?: string;
    category?: string;
    verification_status?: string;
    severity?: string;
    search?: string;
    limit?: number;
  }) => request<ThreatIntelListResponse>(`/api/v1/threat-intel${buildQuery(params)}`),

  updateThreatIntelStatus: (
    leadId: string,
    payload: { verification_status: ThreatIntelVerificationStatus; rationale?: string }
  ) =>
    request<ThreatIntelLeadItem>(`/api/v1/threat-intel/${leadId}/status`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  listOssComponents: (params: {
    org_id?: string;
    license_risk?: string;
    is_outdated?: boolean;
    is_malicious_flagged?: boolean;
    ecosystem?: string;
    search?: string;
    limit?: number;
  }) => request<OSSComponentListResponse>(`/api/v1/oss-components${buildQuery(params)}`),

  bootstrapBankingSandbox: () =>
    request<{
      status: string;
      disclaimer: string;
      organization: Organization;
      baseline_scan: ScanRecord;
      drift_scan: ScanRecord;
      highlights: Record<string, unknown>;
    }>("/api/v1/demo/bootstrap-sandbox", {
      method: "POST",
      body: JSON.stringify({}),
    }),

  getEvaluationBenchmark: (orgId: string, recordAudit = false) =>
    request<EvaluationBenchmarkResponse>(
      `/api/v1/evaluation/benchmark/${orgId}${buildQuery({ record_audit: recordAudit || undefined })}`
    ),

  listTickets: (params: {
    org_id?: string;
    status?: string;
    owner_team?: string;
    finding_type?: string;
    limit?: number;
  }) => request<RemediationTicketListResponse>(`/api/v1/ops/tickets${buildQuery(params)}`),

  createTicket: (payload: {
    org_id: string;
    finding_type: FindingType;
    finding_id: string;
    title: string;
    severity?: string;
    owner_team?: OwnerTeam;
    notes?: string;
  }) =>
    request<RemediationTicketItem>("/api/v1/ops/tickets", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  updateTicket: (
    ticketId: string,
    payload: { status?: TicketStatus; owner_team?: OwnerTeam; notes?: string }
  ) =>
    request<RemediationTicketItem>(`/api/v1/ops/tickets/${ticketId}`, {
      method: "PATCH",
      body: JSON.stringify(payload),
    }),

  exportSiemCef: async (orgId: string): Promise<{ filename: string; content: string }> => {
    const res = await fetch(
      `${API_BASE_URL}/api/v1/ops/export/siem/${orgId}?format=cef`,
      {
        headers: { "X-Aegis-Role": activeActorRole },
        cache: "no-store",
      }
    );
    if (!res.ok) {
      throw new Error(await parseErrorResponse(res));
    }
    return {
      filename: `aegisgraph-siem-${orgId.slice(0, 8)}.cef`,
      content: await res.text(),
    };
  },

  exportSiemJson: (orgId: string) =>
    request<Record<string, unknown>>(`/api/v1/ops/export/siem/${orgId}?format=json`),

  previewItsmWebhook: (payload: {
    org_id?: string;
    target_system: "jira" | "servicenow";
    finding_type: string;
    finding_id: string;
    title: string;
    severity: string;
    owner_team: string;
    summary?: string;
    recommended_action?: string;
    evidence_excerpt?: string;
  }) =>
    request<ITSMPreviewResponse>("/api/v1/ops/export/itsm-preview", {
      method: "POST",
      body: JSON.stringify(payload),
    }),

  listAuditLogs: (params: {
    org_id?: string;
    actor_role?: string;
    action_type?: string;
    limit?: number;
  }) => request<AuditLogListResponse>(`/api/v1/ops/audit-logs${buildQuery(params)}`),
};

export const AU_BANK_DEMO_ORG = {
  name: "AU Small Finance Bank",
  primary_domains: ["aubank.in"],
  allowed_scope: ["aubank.in", "*.aubank.in"],
  known_inventory: ["aubank.in", "netbanking.aubank.in", "api.aubank.in"],
  expected_tls_orgs: ["AU Small Finance Bank Limited"],
  brand_favicon_hashes: ["-1492837461"],
};
