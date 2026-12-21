export type ScanMode = "snapshot_replay" | "live_passive";

export interface HealthResponse {
  status: string;
  service: string;
  phase: string;
  default_scan_mode: string;
}

export interface Organization {
  id: string;
  name: string;
  primary_domains: string[];
  allowed_scope: string[];
  known_inventory: string[];
  expected_tls_orgs: string[];
  brand_favicon_hashes: string[];
  created_at: string;
  updated_at: string;
}

export interface ScanRecord {
  id: string;
  org_id: string;
  mode: string;
  status: string;
  target_domains: string[];
  started_at: string;
  completed_at: string | null;
  summary_json: Record<string, unknown>;
  error_message: string | null;
}

export interface AssetItem {
  id: string;
  org_id: string;
  hostname: string;
  asset_type: string;
  is_shadow: boolean;
  attribution_confidence: number;
  attribution_signals_json: {
    score?: number;
    confidence_band?: string;
    matched_count?: number;
    signals?: Array<{
      signal: string;
      matched: boolean;
      weight: number;
      max_weight: number;
      source: string;
      detail: string;
    }>;
  };
  ip_addresses: string[];
  asn: string | null;
  cloud_provider: string | null;
  cdn_waf: string | null;
  tls_metadata_json: Record<string, unknown>;
  favicon_hash: string | null;
  first_seen: string;
  last_seen: string;
  evidence_json: Record<string, unknown>;
  environment: string;
  env_confidence: number;
  env_evidence_json: Array<{
    feature: string;
    category: string;
    target_env: string;
    weight: number;
    detail: string;
  }>;
  is_exposed_non_prod: boolean;
}

export interface AssetListResponse {
  total: number;
  shadow_count: number;
  items: AssetItem[];
}

export interface EnvironmentSummaryResponse {
  total_assets: number;
  exposed_non_prod_count: number;
  counts_by_environment: Record<string, number>;
  exposed_non_prod_alerts: Array<{
    asset_id: string;
    org_id: string;
    hostname: string;
    asset_type: string;
    environment: string;
    env_confidence: number;
    is_shadow: boolean;
    cdn_waf: string | null;
    ip_addresses: string[];
    env_evidence_json: Array<{
      feature: string;
      category: string;
      target_env: string;
      weight: number;
      detail: string;
    }>;
  }>;
}

export interface APIItem {
  id: string;
  org_id: string;
  asset_id: string;
  endpoint_url: string;
  protocol: string;
  api_version: string | null;
  auth_mechanism: string;
  is_documented: boolean;
  is_shadow_api: boolean;
  exposure_level: string;
  discovery_source: string;
  evidence_json: Record<string, unknown>;
  confidence_score: number;
  first_seen: string;
  last_seen: string;
}

export interface APIListResponse {
  total: number;
  shadow_api_count: number;
  documented_count: number;
  internal_leaked_count: number;
  items: APIItem[];
}

export interface TechnologyItem {
  id: string;
  asset_id: string;
  category: string;
  product_name: string;
  raw_version: string | null;
  normalized_cpe: string | null;
  confidence_score: number;
  evidence_json: Record<string, unknown>;
  previous_version: string | null;
  version_changed: boolean;
  first_seen: string;
  last_seen: string;
}

export interface TechnologyListResponse {
  total: number;
  version_changed_count: number;
  items: TechnologyItem[];
}

export interface VulnerabilityItem {
  id: string;
  asset_id: string;
  technology_id: string;
  cve_id: string;
  cvss_score: number | null;
  cvss_severity: string | null;
  epss_score: number | null;
  epss_percentile: number | null;
  is_cisa_kev: boolean;
  raw_description: string;
  ai_verdict: string;
  ai_confidence: number;
  ai_reasoning: string;
  mitigating_controls_json: string[];
  evidence_json: Record<string, unknown>;
  remediation_steps: string;
  first_seen: string;
  last_seen: string;
}

export interface VulnerabilityListResponse {
  total: number;
  cisa_kev_count: number;
  likely_exploitable_count: number;
  needs_manual_review_count?: number;
  false_positive_count: number;
  mitigated_by_waf_count: number;
  items: VulnerabilityItem[];
}

export interface TriageFunnelResponse {
  scan_id: string;
  org_id: string;
  mode: string;
  raw_cves_matched: number;
  after_cpe_norm: number;
  after_epss_kev: number;
  verified_actionable: number;
  noise_eliminated: number;
  noise_reduction_pct: number;
  verdict_breakdown: Record<string, number>;
  stage_explanations: Array<{
    stage: string;
    count: number;
    description: string;
  }>;
}

export interface ThirdPartyVendor {
  id: string;
  org_id: string;
  vendor_name: string;
  domain: string;
  category: string;
  tier: string;
  risk_score: number;
  risk_factors_json: Array<{
    code: string;
    severity: string;
    points: number;
    detail: string;
    evidence?: unknown;
  }>;
  evidence_json: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export interface ThirdPartyListResponse {
  total: number;
  third_party_count: number;
  fourth_party_count: number;
  items: ThirdPartyVendor[];
}

export interface GraphNodeData {
  id: string;
  raw_id: string;
  node_type: string;
  label: string;
  risk_score: number;
  metadata: Record<string, unknown>;
}

export interface GraphEdgeData {
  id: string;
  source: string;
  target: string;
  relationship: string;
  confidence_score: number;
  evidence_json: Record<string, unknown>;
}

export interface AttackGraphResponse {
  org_id: string;
  org_name: string;
  backend: string;
  nodes: GraphNodeData[];
  edges: GraphEdgeData[];
  stats: {
    total_nodes: number;
    total_edges: number;
    nodes_by_type: Record<string, number>;
    edges_by_relationship: Record<string, number>;
    third_party_vendors: number;
    fourth_party_vendors: number;
  };
}

export interface BreachSimulationResponse {
  org_id: string;
  org_name: string;
  simulated_entry_node: GraphNodeData;
  blast_radius_summary: {
    total_impacted_nodes: number;
    impacted_third_party_count: number;
    impacted_asset_count: number;
    impacted_production_asset_count: number;
    impacted_api_count: number;
    max_business_criticality: number;
    impacted_assets: string[];
  };
  blast_radius_nodes: GraphNodeData[];
  blast_radius_edges: Array<{
    source: string;
    target: string;
    relationship: string;
    evidence_json: Record<string, unknown>;
  }>;
  attack_paths: Array<{
    business_criticality: number;
    hop_count: number;
    path_summary: string;
    steps: Array<{
      node_id: string;
      node_type: string;
      label: string;
    }>;
  }>;
  impact_narrative: string;
  remediation_playbook: string[];
}

export interface BRISCFactor {
  score: number;
  weight: number;
  weighted_points: number;
  reason: string;
}

export interface PrioritizedRiskItem {
  rank: number;
  risk_id: string;
  org_id: string;
  risk_type: string;
  title: string;
  asset_id: string | null;
  asset_hostname: string;
  environment: string;
  brisc_score: number;
  severity_tier: string;
  score_breakdown: {
    formula: string;
    composite_score: number;
    severity_tier: string;
    factors: {
      exploitability: BRISCFactor;
      business_criticality: BRISCFactor;
      exposure: BRISCFactor;
      edge_waf_gap: BRISCFactor;
      confidence: BRISCFactor;
    };
  };
  summary: string;
  recommended_action: string;
  evidence_json: Record<string, unknown>;
}

export interface PrioritizedRiskListResponse {
  total: number;
  tier_counts: Record<string, number>;
  formula: string;
  items: PrioritizedRiskItem[];
}

export interface DriftEventItem {
  id: string;
  org_id: string;
  previous_scan_id: string | null;
  current_scan_id: string;
  event_type: string;
  severity: string;
  title: string;
  before_json: Record<string, unknown>;
  after_json: Record<string, unknown>;
  detected_at: string;
}

export interface DriftTimelineResponse {
  org_id: string;
  total: number;
  counts_by_type: Record<string, number>;
  counts_by_severity: Record<string, number>;
  items: DriftEventItem[];
}

export type ThreatIntelVerificationStatus =
  | "UNCORROBORATED_LEAD"
  | "ANALYST_CONFIRMED"
  | "DISMISSED";

export interface ThreatIntelLeadItem {
  id: string;
  org_id: string;
  asset_id: string | null;
  asset_hostname: string | null;
  vendor_id: string | null;
  vendor_name: string | null;
  vendor_domain: string | null;
  category: string;
  indicator_value: string;
  title: string;
  severity: string;
  verification_status: ThreatIntelVerificationStatus;
  source_name: string;
  source_reliability: string;
  observed_at: string;
  confidence_score: number;
  safe_excerpt: string;
  evidence_json: Record<string, unknown>;
  recommended_action: string;
  analyst_rationale: string | null;
  reviewed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ThreatIntelListResponse {
  total: number;
  uncorroborated_count: number;
  confirmed_count: number;
  dismissed_count: number;
  counts_by_category: Record<string, number>;
  counts_by_severity: Record<string, number>;
  items: ThreatIntelLeadItem[];
}

export interface OSSComponentItem {
  id: string;
  org_id: string;
  asset_id: string;
  asset_hostname: string | null;
  asset_environment: string | null;
  package_name: string;
  version: string | null;
  ecosystem: string;
  license_type: string;
  license_risk: string;
  is_outdated: boolean;
  is_malicious_flagged: boolean;
  linked_cves_json: string[];
  evidence_json: Record<string, unknown>;
  first_seen: string;
  last_seen: string;
}

export interface OSSComponentListResponse {
  total: number;
  outdated_count: number;
  high_license_risk_count: number;
  malicious_flagged_count: number;
  counts_by_license_risk: Record<string, number>;
  counts_by_ecosystem: Record<string, number>;
  items: OSSComponentItem[];
}

export type AegisRole = "SECURITY_ADMIN" | "SOC_ANALYST" | "CISO_VIEWER";

export type FindingType =
  | "CVE"
  | "SUPPLY_CHAIN"
  | "SHADOW_ASSET"
  | "DRIFT"
  | "THREAT_LEAD";

export type OwnerTeam = "AppSec" | "Cloud Infra" | "Vendor Risk / TPRM" | "SOC L2";

export type TicketStatus = "OPEN" | "IN_PROGRESS" | "MITIGATED" | "ACCEPTED_RISK";

export interface BenchmarkMetricPair {
  metric_key: string;
  label: string;
  unit: string;
  baseline_value: number;
  aegisgraph_value: number;
  delta: number;
  higher_is_better: boolean;
  explanation: string;
}

export interface BenchmarkCategoryReport {
  category_id: string;
  title: string;
  summary: string;
  metrics: BenchmarkMetricPair[];
  details: Record<string, unknown>;
}

export interface EvaluationBenchmarkResponse {
  org_id: string;
  org_name: string;
  evaluated_at: string;
  dataset_version: string;
  dataset_summary: Record<string, number>;
  headline_comparison: {
    cve_false_positive_rate_baseline_pct: number;
    cve_false_positive_rate_aegis_pct: number;
    cve_precision_baseline_pct: number;
    cve_precision_aegis_pct: number;
    env_f1_baseline_pct: number;
    env_f1_aegis_pct: number;
    shadow_recall_baseline_pct: number;
    shadow_recall_aegis_pct: number;
    evidence_coverage_aegis_pct: number;
  };
  categories: BenchmarkCategoryReport[];
  confidence_calibration: {
    buckets: Array<{
      bucket: string;
      sample_count: number;
      accuracy_pct: number | null;
    }>;
    overall_accuracy_pct: number;
  };
  live_operational_telemetry: {
    total_records_audited: number;
    evidence_coverage_pct: number;
    high_risk_context_linked_pct: number;
    drift_alert_latency_ms: number;
    graph_edges_active: number;
  };
}

export interface RemediationTicketItem {
  id: string;
  org_id: string;
  finding_type: FindingType;
  finding_id: string;
  title: string;
  severity: string;
  owner_team: OwnerTeam;
  status: TicketStatus;
  sla_due_at: string;
  external_ref: string;
  notes: string | null;
  created_at: string;
  updated_at: string;
}

export interface RemediationTicketListResponse {
  total: number;
  counts_by_status: Record<string, number>;
  counts_by_team: Record<string, number>;
  items: RemediationTicketItem[];
}

export interface ITSMPreviewResponse {
  target_system: string;
  simulated_endpoint: string;
  http_method: string;
  headers: Record<string, string>;
  payload: Record<string, unknown>;
  generated_at: string;
}

export interface AuditLogItem {
  id: string;
  org_id: string | null;
  actor_role: AegisRole;
  action_type: string;
  target: string;
  details_json: Record<string, unknown>;
  timestamp: string;
}

export interface AuditLogListResponse {
  total: number;
  counts_by_role: Record<string, number>;
  counts_by_action: Record<string, number>;
  items: AuditLogItem[];
}
