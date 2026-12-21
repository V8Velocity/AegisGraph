"use client";

import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { aegisApi, AU_BANK_DEMO_ORG, setApiActorRole } from "@/lib/api";
import type {
  AegisRole,
  FindingType,
  Organization,
  OwnerTeam,
  PrioritizedRiskItem,
  ScanMode,
  ScanRecord,
} from "@/types/aegis";

export type ProvenanceKind = "model_prediction" | "deterministic_rule" | "manual_supplied";

export interface EvidenceObservation {
  label: string;
  detail: string;
  source?: string;
}

export interface EvidenceScoreBreakdownItem {
  label: string;
  value: string;
  detail?: string;
  tone?: "coral" | "cobalt" | "neutral";
}

export interface EvidenceDrawerPayload {
  title: string;
  subtitle?: string;
  badge?: string;
  badgeTone?: "cobalt" | "coral" | "neutral";
  findingType?: FindingType;
  findingId?: string;
  ownerTeam?: OwnerTeam;
  summary?: string;
  severity?: string;
  priority?: string;
  confidence?: number;
  evidenceSource?: string;
  provenanceKind?: ProvenanceKind;
  provenanceNote?: string;
  observations?: EvidenceObservation[];
  codeSnippet?: string;
  codeMeta?: string;
  classificationExplanation?: string;
  briscBreakdown?: PrioritizedRiskItem["score_breakdown"];
  scoreBreakdownItems?: EvidenceScoreBreakdownItem[];
  remediation?: string;
  remediationSteps?: string[];
  lastUpdated?: string | null;
  humanReviewStatus?: string;
  json: Record<string, unknown>;
}

interface ToastMessage {
  id: number;
  tone: "cobalt" | "coral";
  text: string;
}

interface AegisContextValue {
  backendOnline: boolean;
  loadingInit: boolean;
  organizations: Organization[];
  selectedOrg: Organization | null;
  selectOrgId: (id: string) => void;
  scans: ScanRecord[];
  latestScan: ScanRecord | null;
  scanMode: ScanMode;
  setScanMode: (mode: ScanMode) => void;
  actorRole: AegisRole;
  setActorRole: (role: AegisRole) => void;
  isScanning: boolean;
  refreshToken: number;
  triggerScan: (opts?: { mode?: ScanMode; snapshotVariant?: string | null }) => Promise<void>;
  loadAuBankDemo: () => Promise<void>;
  scanCustomDomain: (domain: string, mode?: ScanMode) => Promise<void>;
  refreshWorkspace: () => Promise<void>;
  evidenceDrawer: EvidenceDrawerPayload | null;
  openEvidence: (payload: EvidenceDrawerPayload) => void;
  closeEvidence: () => void;
  toast: ToastMessage | null;
  notify: (text: string, tone?: "cobalt" | "coral") => void;
}

const AegisContext = createContext<AegisContextValue | null>(null);

const STORAGE_ORG_KEY = "aegisgraph_selected_org_id";
const STORAGE_MODE_KEY = "aegisgraph_scan_mode";
const STORAGE_ROLE_KEY = "aegisgraph_actor_role";

function readSessionValue(key: string): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.sessionStorage.getItem(key);
  } catch {
    return null;
  }
}

function writeSessionValue(key: string, value: string | null) {
  if (typeof window === "undefined") return;
  try {
    if (value) window.sessionStorage.setItem(key, value);
    else window.sessionStorage.removeItem(key);
  } catch {
    // storage unavailable
  }
}

export function AegisProvider({ children }: { children: React.ReactNode }) {
  const [backendOnline, setBackendOnline] = useState(true);
  const [loadingInit, setLoadingInit] = useState(true);
  const [organizations, setOrganizations] = useState<Organization[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);
  const [scans, setScans] = useState<ScanRecord[]>([]);
  const [scanMode, setScanModeState] = useState<ScanMode>("snapshot_replay");
  const [actorRole, setActorRoleState] = useState<AegisRole>("SECURITY_ADMIN");
  const [isScanning, setIsScanning] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);
  const [evidenceDrawer, setEvidenceDrawer] = useState<EvidenceDrawerPayload | null>(null);
  const [toast, setToast] = useState<ToastMessage | null>(null);

  const setScanMode = useCallback((mode: ScanMode) => {
    setScanModeState(mode);
    writeSessionValue(STORAGE_MODE_KEY, mode);
  }, []);

  const setActorRole = useCallback((role: AegisRole) => {
    setApiActorRole(role);
    setActorRoleState(role);
    writeSessionValue(STORAGE_ROLE_KEY, role);
  }, []);

  const notify = useCallback((text: string, tone: "cobalt" | "coral" = "cobalt") => {
    const id = Date.now();
    setToast({ id, tone, text });
    window.setTimeout(() => {
      setToast((prev) => (prev?.id === id ? null : prev));
    }, 4500);
  }, []);

  const fetchOrgsAndScans = useCallback(async (preferredOrgId?: string | null) => {
    try {
      await aegisApi.health();
      setBackendOnline(true);
      const orgs = await aegisApi.listOrganizations();
      setOrganizations(orgs);

      const storedOrgId = readSessionValue(STORAGE_ORG_KEY);
      const sandboxOrg = orgs.find((o) =>
        o.primary_domains.some((d) => d.includes("sandbox.local"))
      );
      const targetId =
        preferredOrgId && orgs.some((o) => o.id === preferredOrgId)
          ? preferredOrgId
          : selectedOrgId && orgs.some((o) => o.id === selectedOrgId)
            ? selectedOrgId
            : storedOrgId && orgs.some((o) => o.id === storedOrgId)
              ? storedOrgId
              : sandboxOrg?.id || orgs[0]?.id || null;

      setSelectedOrgId(targetId);
      writeSessionValue(STORAGE_ORG_KEY, targetId);

      if (targetId) {
        const orgScans = await aegisApi.listScans(targetId);
        setScans(orgScans);
      } else {
        setScans([]);
      }
    } catch {
      setBackendOnline(false);
    } finally {
      setLoadingInit(false);
    }
  }, [selectedOrgId]);

  useEffect(() => {
    const storedMode = readSessionValue(STORAGE_MODE_KEY);
    if (storedMode === "live_passive" || storedMode === "snapshot_replay") {
      setScanModeState(storedMode);
    }
    const storedRole = readSessionValue(STORAGE_ROLE_KEY);
    if (
      storedRole === "SECURITY_ADMIN" ||
      storedRole === "SOC_ANALYST" ||
      storedRole === "CISO_VIEWER"
    ) {
      setApiActorRole(storedRole);
      setActorRoleState(storedRole);
    }
    void fetchOrgsAndScans();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const selectOrgId = useCallback(async (id: string) => {
    setSelectedOrgId(id);
    writeSessionValue(STORAGE_ORG_KEY, id);
    setScans([]);
    try {
      const orgScans = await aegisApi.listScans(id);
      setScans(orgScans);
      setRefreshToken((n) => n + 1);
    } catch {
      setScans([]);
    }
  }, []);

  const ensureDemoOrg = useCallback(async (): Promise<Organization> => {
    const existing = await aegisApi.listOrganizations();
    const found = existing.find((o) => o.name === AU_BANK_DEMO_ORG.name) || existing[0];
    if (found) return found;
    return aegisApi.createOrganization(AU_BANK_DEMO_ORG);
  }, []);

  const triggerScan = useCallback(
    async (opts?: { mode?: ScanMode; snapshotVariant?: string | null }) => {
      if (isScanning) return;
      setIsScanning(true);
      const activeMode = opts?.mode || scanMode;
      try {
        let org = organizations.find((o) => o.id === selectedOrgId) || null;
        if (!org) {
          org = await ensureDemoOrg();
        }
        // Prevent accidentally reverting the 2-scan Banking Sandbox back to Day-1 baseline
        if (
          activeMode === "snapshot_replay" &&
          !opts?.snapshotVariant &&
          org.primary_domains.includes("demo-bank.sandbox.local")
        ) {
          const res = await aegisApi.bootstrapBankingSandbox();
          await fetchOrgsAndScans(res.organization.id);
          setRefreshToken((n) => n + 1);
          const totalAssets = Number(res.highlights?.total_assets_day2 ?? 0);
          const drifts = Number(res.highlights?.drift_events_detected ?? 0);
          notify(
            `Synthetic Demo refreshed: ${totalAssets} assets, ${drifts} drift alerts.`,
            "cobalt"
          );
          return;
        }
        const scan = await aegisApi.startScan({
          org_id: org.id,
          mode: activeMode,
          target_domains: org.primary_domains,
          snapshot_variant: opts?.snapshotVariant || null,
        });
        await fetchOrgsAndScans(org.id);
        setRefreshToken((n) => n + 1);
        const totalAssets = Number(scan.summary_json?.total_assets_discovered ?? 0);
        const driftCount = Number(scan.summary_json?.drift_events_detected ?? 0);
        notify(
          opts?.snapshotVariant === "drift_demo"
            ? `Day-2 Drift Scan complete: ${totalAssets} assets analyzed, ${driftCount} drift alerts recorded.`
            : `Passive scan complete (${activeMode === "live_passive" ? "Live Passive" : "Demo Snapshot"}): ${totalAssets} assets attributed.`,
          "cobalt"
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : "Scan failed";
        notify(msg, "coral");
      } finally {
        setIsScanning(false);
      }
    },
    [ensureDemoOrg, fetchOrgsAndScans, isScanning, notify, organizations, scanMode, selectedOrgId]
  );

  const loadAuBankDemo = useCallback(async () => {
    if (isScanning) return;
    setIsScanning(true);
    setScanMode("snapshot_replay");
    try {
      const res = await aegisApi.bootstrapBankingSandbox();
      await fetchOrgsAndScans(res.organization.id);
      setRefreshToken((n) => n + 1);
      const rawAssets = res.highlights?.total_assets_day2;
      const assets = typeof rawAssets === "number" && Number.isFinite(rawAssets) ? rawAssets : 0;
      const rawDrifts = res.highlights?.drift_events_detected;
      const drifts = typeof rawDrifts === "number" && Number.isFinite(rawDrifts) ? rawDrifts : 0;
      notify(
        `Synthetic Demo loaded (2-Scan Drift): ${assets} assets analyzed, ${drifts} drift alerts.`,
        "cobalt"
      );
    } catch (err) {
      notify(err instanceof Error ? err.message : "Failed to load banking demo", "coral");
    } finally {
      setIsScanning(false);
    }
  }, [fetchOrgsAndScans, isScanning, notify]);

  const scanCustomDomain = useCallback(
    async (rawDomain: string, modeOverride?: ScanMode) => {
      const clean = rawDomain.trim().toLowerCase().replace(/^https?:\/\//, "").split("/")[0];
      if (!clean || isScanning) return;
      setIsScanning(true);
      const activeMode = modeOverride || scanMode;
      try {
        // Register or reuse an org for the custom domain (still strictly checked against global ALLOWED_TARGETS!)
        const existing = await aegisApi.listOrganizations();
        let org = existing.find((o) => o.primary_domains.includes(clean));
        if (!org) {
          org = await aegisApi.createOrganization({
            name: `Authorized Scope (${clean})`,
            primary_domains: [clean],
            allowed_scope: [clean, `*.${clean}`],
            known_inventory: [clean],
          });
        }
        const scan = await aegisApi.startScan({
          org_id: org.id,
          mode: activeMode,
          target_domains: [clean],
        });
        await fetchOrgsAndScans(org.id);
        setRefreshToken((n) => n + 1);
        const totalAssets = Number(scan.summary_json?.total_assets_discovered ?? 0);
        notify(
          `Passive scan of '${clean}' (${activeMode}) succeeded: ${totalAssets} asset(s) discovered.`,
          "cobalt"
        );
      } catch (err) {
        notify(err instanceof Error ? err.message : "Scan blocked by guardrail", "coral");
      } finally {
        setIsScanning(false);
      }
    },
    [fetchOrgsAndScans, isScanning, notify, scanMode]
  );

  const refreshWorkspace = useCallback(async () => {
    await fetchOrgsAndScans(selectedOrgId);
    setRefreshToken((n) => n + 1);
  }, [fetchOrgsAndScans, selectedOrgId]);

  const selectedOrg = organizations.find((o) => o.id === selectedOrgId) || null;
  const scopedScans = scans.filter((s) => s.org_id === selectedOrgId);
  const latestScan =
    scopedScans.find((s) => s.status === "completed") || scopedScans[0] || null;

  return (
    <AegisContext.Provider
      value={{
        backendOnline,
        loadingInit,
        organizations,
        selectedOrg,
        selectOrgId,
        scans: scopedScans,
        latestScan,
        scanMode,
        setScanMode,
        actorRole,
        setActorRole,
        isScanning,
        refreshToken,
        triggerScan,
        loadAuBankDemo,
        scanCustomDomain,
        refreshWorkspace,
        evidenceDrawer,
        openEvidence: setEvidenceDrawer,
        closeEvidence: () => setEvidenceDrawer(null),
        toast,
        notify,
      }}
    >
      {children}
    </AegisContext.Provider>
  );
}

export function useAegis() {
  const ctx = useContext(AegisContext);
  if (!ctx) {
    throw new Error("useAegis must be used inside AegisProvider");
  }
  return ctx;
}
