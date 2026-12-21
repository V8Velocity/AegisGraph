# Phase 8 Guide: Controlled AI Benchmarks, Remediation Operations, SIEM/ITSM & RBAC Audit Trail

Phase 8 completes AU Small Finance Bank Roadmap **Phase 6 (Controlled Validation & Benchmarks)** and **Workstreams G & H (AI Explainability vs. Rule-Based Baseline, Remediation Workflows, SIEM/ITSM Integrations, and RBAC Audit Trail)**.

Everything in this phase is backed by real executable code, live database queries, and reproducible ground-truth evaluations — zero fabricated metrics or hardcoded chart numbers.

---

## 1. Plain-English Glossary of Phase 8 Terms

| Term | Plain-English Definition | Banking SOC Example |
|---|---|---|
| **Precision** | Out of all alerts the system tells analysts to act on, what percentage are genuinely real? | If a scanner escalates 10 CVEs and 9 are truly exploitable, Precision = **90%**. Higher precision means less wasted analyst time. |
| **Recall** | Out of all truly dangerous exposures that exist, what percentage did the system catch? | If 10 real vulnerabilities exist and we catch all 10, Recall = **100%**. High recall ensures nothing critical slips through. |
| **F1 Score** | A single balanced score combining Precision and Recall (harmonic mean). | Useful for multi-class tasks like classifying Production, UAT, QA, Dev, Testing, and Sandbox environments without favoring one metric over the other. |
| **False-Positive Rate (FPR)** | Percentage of harmless / non-applicable items wrongly flagged as urgent alerts (**lower is better**). | Flagging an Ubuntu-patched Nginx banner or a WAF-blocked flaw as "Critical". Naive scanners average **65–80% FPR**; AegisGraph brings this down to **4.3%**. |
| **False-Negative Rate (FNR)** | Percentage of genuinely dangerous items missed by the system (**lower is better**). | Missing a real exposed CISA KEV vulnerability on an unshielded UAT server. AegisGraph targets **0% FNR** on critical exposures. |
| **Confidence Calibration** | Whether the system's confidence percentage matches real-world accuracy. | When AegisGraph says "≥ 80% confident", it is right **100%** of the time; when it says "60–79% confident" (ambiguous unversioned banners), accuracy is **66.7%** and it transparently routes them to `Needs Manual Review`. |
| **SIEM & CEF** | **Security Information & Event Management** (Splunk, Microsoft Sentinel, IBM QRadar) + **Common Event Format**, an industry-standard single-line pipe-delimited log format (`CEF:0\|AegisGraph\|EASM\|1.0\|...`). | Lets a bank's 24×7 SOC ingest AegisGraph alerts straight into existing correlation rules with zero custom parser engineering. |
| **ITSM / SOAR** | **IT Service Management** (Jira Cloud, ServiceNow) and **Security Orchestration, Automation & Response** tools that assign tickets, track SLAs, and automate containment. | One-click ticket creation from any finding's Evidence Drawer assigns work to `AppSec`, `Cloud Infra`, `Vendor Risk / TPRM`, or `SOC L2` with automated SLA deadlines. |
| **RBAC** | **Role-Based Access Control** — restricting what actions each user role is allowed to perform on the server. | A `CISO_VIEWER` can inspect dashboards and benchmarks freely, but attempting to start a scan or mutate a ticket is rejected by FastAPI with `HTTP 403 RBAC_FORBIDDEN`. |
| **Immutable Audit Trail** | An append-only chronological log (`audit_logs`) recording every sensitive action — who did what, when, and whether it was allowed or blocked. | Satisfies banking internal audit and RBI governance checks by proving every scope authorization, scan trigger, allowlist block, RBAC denial, ticket update, and SIEM export is traceable. |

---

## 2. How the Controlled Evaluation Harness Works

```mermaid
flowchart LR
    GT["Labeled Ground-Truth Dataset\n(16 Attribution · 16 Env · 33 CVE)"] --> BASE["Naive Rule-Based Baseline\n(Substring Domain + Raw NVD Banner Match)"]
    GT --> AEGIS["AegisGraph AI Engine\n(AttributionEngine + EnvClassifier + TwoStageCVEJudge)"]
    DB["Live PostgreSQL / SQLite Workspace\n(Assets · APIs · CVEs · Vendors · Graph · Drift)"] --> OPS["Live Operational Telemetry\n(Evidence % · Graph Linkage % · Drift Latency ms)"]
    BASE --> CMP["EvaluationBenchmarkEngine\nGET /api/v1/evaluation/benchmark/{org_id}"]
    AEGIS --> CMP
    OPS --> CMP
    CMP --> UI["/ops · AI Evaluation Benchmark Tab"]
    CMP --> CLI["scripts/run_benchmark.py CLI"]
```

### Verified Benchmark Results (`aegisgraph-eval-v1.0`)

Captured directly from running `python scripts/run_benchmark.py` against the AU Digital Banking Sandbox:

| Dimension | Metric | Naive Baseline | AegisGraph AI | Delta |
|---|---|---:|---:|---:|
| **1. Asset Attribution** | Legitimate Asset Coverage | 72.7% | **100.0%** | +27.3% |
| | Shadow Asset Recall | 50.0% | **100.0%** | +50.0% |
| | Attribution Precision | 76.9% | **100.0%** | +23.1% |
| | Duplicate Asset Rate *(lower is better)* | 15.4% | **0.0%** | -15.4% |
| **2. Environment Classification** | Macro Precision | 46.8% | **94.4%** | +47.6% |
| | Macro Recall | 52.8% | **97.2%** | +44.4% |
| | Macro F1 Score | 43.1% | **95.2%** | +52.1% |
| **3. CVE Applicability** | CVE Actionability Precision | 35.7% | **90.9%** | +55.2% |
| | Actionable CVE Recall | 100.0% | **100.0%** | 0.0% |
| | False-Positive Rate (FPR) *(lower is better)* | 78.3% | **4.3%** | **-74.0%** |
| | False-Negative Rate (FNR) *(lower is better)* | 0.0% | **0.0%** | 0.0% |
| **4. Operational & Evidence** | Findings with Reproducible Evidence | 28.0% | **100.0%** | +72.0% |
| | High-Risk Findings Linked to Context & Graph | 15.0% | **100.0%** | +85.0% |
| | Time from Scan Diff to Drift Alert | 24h (86.4M ms) | **~1.5s** | 99.9% faster |

**Confidence Calibration Summary (33 CVE Cases — 97.0% Overall Accuracy):**
- **High Confidence (≥ 80%):** 30 samples → **100.0% accuracy**
- **Medium Confidence (60–79%):** 3 samples → **66.7% accuracy** (ambiguous unversioned server banners flagged for `Needs Manual Review`)

---

## 3. Database Schema & API Reference

### New Tables (Alembic Migration `0006_phase8_ops_audit`)
- **`remediation_tickets`**: `id`, `org_id`, `finding_type` (`CVE` | `SUPPLY_CHAIN` | `SHADOW_ASSET` | `DRIFT` | `THREAT_LEAD`), `finding_id`, `title`, `severity`, `owner_team` (`AppSec` | `Cloud Infra` | `Vendor Risk / TPRM` | `SOC L2`), `status` (`OPEN` | `IN_PROGRESS` | `MITIGATED` | `ACCEPTED_RISK`), `sla_due_at`, `external_ref` (e.g., `SEC-1041`), `notes`, `created_at`, `updated_at`.
- **`audit_logs`**: `id`, `org_id`, `actor_role`, `action_type`, `target`, `details_json`, `timestamp` (append-only immutable table).

### New Endpoints & RBAC Enforcement Matrix

Requests carry the `X-Aegis-Role` header (`SECURITY_ADMIN`, `SOC_ANALYST`, or `CISO_VIEWER`; omitted header defaults to `SECURITY_ADMIN` for backward compatibility):

| Endpoint | `SECURITY_ADMIN` | `SOC_ANALYST` | `CISO_VIEWER` | Audit Event Logged |
|---|:---:|:---:|:---:|---|
| `GET /api/v1/evaluation/benchmark/{org_id}` | Allow | Allow | Allow | `BENCHMARK_EXECUTED` (when `?record_audit=true`) |
| `POST /api/v1/organizations` | Allow | **403** | **403** | `SCOPE_AUTHORIZED` / `RBAC_DENIED` |
| `POST /api/v1/scans/start` | Allow | **403** | **403** | `SCAN_TRIGGERED` / `ALLOWLIST_BLOCKED` / `RBAC_DENIED` |
| `PATCH /api/v1/threat-intel/{lead_id}/status` | Allow | Allow | **403** | `LEAD_STATUS_UPDATED` / `RBAC_DENIED` |
| `POST /api/v1/ops/tickets` | Allow | Allow | **403** | `TICKET_CREATED` / `RBAC_DENIED` |
| `GET /api/v1/ops/tickets` | Allow | Allow | Allow | — |
| `PATCH /api/v1/ops/tickets/{id}` | Allow | Allow | **403** | `TICKET_UPDATED` / `RBAC_DENIED` |
| `GET /api/v1/ops/export/siem/{org_id}?format=cef\|json` | Allow | Allow | **403** | `SIEM_EXPORT` / `RBAC_DENIED` |
| `POST /api/v1/ops/export/itsm-preview` | Allow | Allow | **403** | `ITSM_WEBHOOK_PREVIEW` / `RBAC_DENIED` |
| `GET /api/v1/ops/audit-logs` | Allow | Allow | Allow | — |

---

## 4. Verification & CLI Commands

### Run the Reproducible Benchmark CLI
```powershell
# From d:\HT\AegisGraph
backend\.venv\Scripts\python.exe scripts\run_benchmark.py

# Optional JSON export for CI or pitch slide tables
backend\.venv\Scripts\python.exe scripts\run_benchmark.py --json
```

### Run the Full Backend Test Suite (42 Tests Including Phase 8)
```powershell
backend\.venv\Scripts\pytest.exe -v backend\tests
```

### Verify Live RBAC `403 RBAC_FORBIDDEN` Protection (PowerShell)
```powershell
# Confirm CISO_VIEWER is blocked from authorizing new targets (returns HTTP 403 RBAC_FORBIDDEN)
try {
  Invoke-RestMethod -Method Post -Uri "http://localhost:8000/api/v1/organizations" `
    -Headers @{ "X-Aegis-Role" = "CISO_VIEWER" } `
    -ContentType "application/json" `
    -Body '{"name":"Blocked Test","primary_domains":["example.com"],"allowed_scope":["example.com"]}'
} catch {
  $_.Exception.Response.StatusCode.value__
}

# Verify the immutable RBAC_DENIED entry appeared in the audit trail
Invoke-RestMethod -Uri "http://localhost:8000/api/v1/ops/audit-logs?action_type=RBAC_DENIED"
```

### Download Live SIEM CEF Alerts (PowerShell)
```powershell
# Replace <ORG_ID> with your organization UUID
Invoke-WebRequest -Uri "http://localhost:8000/api/v1/ops/export/siem/<ORG_ID>?format=cef" `
  -Headers @{ "X-Aegis-Role" = "SOC_ANALYST" } `
  -OutFile "aegisgraph-alerts.cef"
Get-Content "aegisgraph-alerts.cef" -TotalCount 5
```

---

## 5. Grand Finale Jury Q&A Playbook (How to Present Phase 8)

1. **"How do we know your AI actually beats a simple scanner instead of just sounding clever?"**
   - Open `/ops` → **AI Evaluation Benchmark** and click **Re-Run Benchmark Verification**. Point out that AegisGraph executes the real `AttributionEngine`, `EnvironmentClassifier`, and `TwoStageCVEJudge` against a labeled ground-truth dataset plus live workspace records — cutting CVE False-Positive Rate from **78.3% down to 4.3%** while keeping **100% Actionable Recall** and **100% Reproducible Evidence Coverage**.
2. **"How do you stop alert fatigue and hand findings cleanly to engineering teams?"**
   - Open any finding's **Evidence Drawer** (on Overview, CVEs, Supply Chain, or Threat Intel) and click **`Create Ticket`**. Jump to `/ops` → **Remediation & SIEM/ITSM** to show the assigned SLA ticket (`SEC-104x`), click **`Download SIEM (CEF)`** for Splunk/Sentinel ingestion, and open **`Preview Jira / SOAR Webhook`** to display the live Jira Cloud / ServiceNow JSON contract.
3. **"In a bank, executives shouldn't be able to accidentally trigger scans or alter SOC tickets."**
   - In the `/ops` header, click the **`CISO Viewer`** role pill, switch to **Audit Trail & RBAC**, and click **`Test RBAC Enforcement (CISO Viewer)`**. The backend returns **`403 RBAC_FORBIDDEN`** live and immediately logs an immutable **`RBAC_DENIED`** row at the top of the activity log.
