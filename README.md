# AegisGraph

**AI-Powered External Attack Surface Management (EASM) & Third-Party Supply-Chain Intelligence Platform**  
*Built for AU Small Finance Bank — AUreka Hackathon (Use Case 4)*

AegisGraph continuously discovers a bank's external digital footprint **100% passively**, uncovers uninventoried **Shadow Assets** and **Shadow APIs** hidden inside JavaScript bundles & CSP headers, cuts **70–95% of CVE false positives** using a Two-Stage AI Applicability Judge, maps **3rd-party & 4th-party supply-chain dependencies** into an interactive Attack Surface Graph with **One-Click What-If Breach Simulation**, prioritizes remediation via a transparent 5-factor **B-RISC** score, and tracks overnight **Continuous Drift** across scans — all running at **₹0 API cost**.

---

## Quick Start (One Command)

### 1. Start the Full Stack (PostgreSQL 16 + Redis 7 + FastAPI + Next.js 15)

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
docker compose up --build -d
```

**macOS / Linux:**
```bash
cp .env.example .env
docker compose up --build -d
```

### 2. Open AegisGraph
- **Web Application (Swiss-Editorial UI):** http://localhost:3000
- **Interactive Swagger API Docs:** http://localhost:8000/docs
- **Health Check:** http://localhost:8000/health

### 3. Load the 2-Scan Authorized Banking Sandbox Demo
- **In the UI:** Click **`Load Banking Demo (2-Scan Drift)`** on http://localhost:3000.
- **Or via CLI:**
  ```powershell
  python scripts/seed_demo.py
  ```
- **Run Automated End-to-End Verification:**
  ```powershell
  # Against live Docker backend:
  python scripts/verify_e2e.py --base-url http://localhost:8000

  # Or standalone in-process (no Docker needed):
  backend\.venv\Scripts\python.exe scripts/verify_e2e.py --in-process
  ```

> **Safety First:** All demo scenarios use a strictly fictionalized authorized banking sandbox (`demo-bank.sandbox.local`). Every scan enforces a hard `TargetAllowlist` (DB `allowed_scope` + env `ALLOWED_TARGETS`), SSRF/private-IP blocking, per-domain rate limiting, read-only `GET`/`HEAD` requests on ports `80`/`443`, and zero active exploitation.

---

## Architecture Summary

| Layer | Technology Stack | Responsibility |
|---|---|---|
| **Frontend (`/frontend`)** | Next.js 15 App Router, TypeScript, Tailwind CSS, Framer Motion, `@xyflow/react` | Swiss-Editorial Enterprise AI interface (`#FFFFFF`, Deep Royal Cobalt `#0038A8`, Vermilion Coral `#FF4D2E`), interactive 5-column Attack Surface Graph, What-If Breach Simulator, CVE Noise Waveform, and slide-over Evidence Drawer |
| **Backend (`/backend`)** | Python 3.11+, Async FastAPI, SQLAlchemy 2.0 (async) + Alembic, Pydantic v2, `httpx`, `dnspython`, `mmh3`, `cryptography`, `networkx` | Banking Guardrails, Passive OSINT Collectors, Environment Classifier, JS Bundle & CSP Forensics, CPE/NVD/EPSS/KEV Threat Feeds, Two-Stage AI Judge, 3rd/4th-Party Mapper, NetworkX Breach Simulator, B-RISC Scorer, and Drift Engine |
| **Data & Cache** | PostgreSQL 16 (`JSONB`), Redis 7 | Normalized audit schema (`organizations`, `scans`, `assets`, `asset_snapshots`, `apis`, `technologies`, `vulnerabilities`, `third_parties`, `dependency_edges`, `drift_events`) + cached NVD/EPSS/KEV threat feeds |
| **Automation (`/scripts`)** | `seed_demo.py`, `verify_e2e.py` | One-click 2-scan demo seeder & 14-point automated end-to-end verification suite |

---

## UC4 Hackathon Rubric Mapping

| UC4 Task / Requirement | AegisGraph Implementation | Verification / UI Route |
|---|---|---|
| **Task 1: Passive External Discovery & Shadow Asset Attribution** | `TargetAllowlist` guardrail + `crt.sh` CT logs + `dnspython` Passive DNS + X.509 TLS + Shodan-compatible MurmurHash3 favicon hashing + 5-signal Entity Resolution | `/assets`, `GET /api/v1/assets`, `POST /api/v1/scans/start` |
| **Task 2: Environment Classification & Website / Shadow API Inventory** | Explainable weighted-feature softmax classifier (`Production`, `UAT`, `QA`, `Dev`, `Testing`, `Sandbox`) + `is_exposed_non_prod` alerts + OpenAPI/GraphQL/robots detector + statement-aware minified JS AST hunter + CSP inspector | `/apis`, `/assets`, `GET /api/v1/apis`, `GET /api/v1/environments/summary` |
| **Task 3: Tech Detection, CPE/CVE Enrichment & AI False-Positive Reduction** | Passive tech fingerprinter with `version_changed` drift + CPE 2.3 normalizer + cached NVD 2.0 / FIRST EPSS / CISA KEV feeds + Two-Stage AI Judge (Ubuntu/Debian backport detection, OS mismatch, WAF mitigation, pluggable Gemini/OpenAI or ₹0 deterministic local judge) | `/vulnerabilities`, `GET /api/v1/technologies`, `GET /api/v1/vulnerabilities/triage-funnel/{scan_id}` |
| **Task 4: 3rd & 4th-Party Supply Chain, Graph & What-If Breach Simulator** | Passive `<script>`/`<link>`/`<iframe>`/CSP/DNS/MX/SPF vendor mapper + 1-hop 4th-party transitive resolution + SRI/CSP risk scoring + NetworkX Attack Surface Graph + transitive Blast Radius simulator | `/graph`, `/supply-chain`, `GET /api/v1/graph/{org_id}`, `POST /api/v1/graph/{org_id}/simulate-breach` |
| **Task 5: Banking Risk Prioritization (B-RISC) & Continuous Drift** | Transparent 5-factor formula `0.25E + 0.25B + 0.20X + 0.15W + 0.15C` + Scan-over-Scan `AssetSnapshot` differ across 9 drift categories + periodic scheduler hook | `/`, `/drift`, `GET /api/v1/risk/prioritized`, `GET /api/v1/drift/{org_id}` |
| **Task 6: Executive & Analyst Dashboard + Evidence Provenance** | Swiss-Editorial Next.js 15 web app with 5 CISO Questions telemetry band, CVE Noise Waveform, expandable `+`/`−` hairline tables, and global slide-over Evidence Drawer | `http://localhost:3000` (all 7 routes) |

---

## Documentation Index

Every phase is documented in plain, human-readable English:

- **[MASTER_STUDY_AND_PITCH_GUIDE.md](docs/MASTER_STUDY_AND_PITCH_GUIDE.md)** — Complete glossary, full 6-phase Mermaid diagram, **5-Minute Live Jury Demo Script**, and **Top 10 Banking Judge Q&A**.
- **[PHASE_1_DISCOVERY_GUIDE.md](docs/PHASE_1_DISCOVERY_GUIDE.md)** — Monorepo, banking guardrails, passive CT/DNS/TLS/favicon discovery & shadow attribution.
- **[PHASE_2_API_AND_ENV_GUIDE.md](docs/PHASE_2_API_AND_ENV_GUIDE.md)** — Environment classification, exposed non-prod alerts & JS/CSP Shadow API forensics.
- **[PHASE_3_TECH_AND_CVE_GUIDE.md](docs/PHASE_3_TECH_AND_CVE_GUIDE.md)** — Technology fingerprinting, CPE 2.3, CVSS/EPSS/KEV enrichment & Two-Stage AI Judge.
- **[PHASE_4_GRAPH_RISK_DRIFT_GUIDE.md](docs/PHASE_4_GRAPH_RISK_DRIFT_GUIDE.md)** — 3rd/4th-party Magecart defense, NetworkX Breach Simulator, worked B-RISC formula & Drift Engine.
- **[PHASE_5_UI_UX_DESIGN_GUIDE.md](docs/PHASE_5_UI_UX_DESIGN_GUIDE.md)** — Swiss-Editorial design system, route-to-API map & frontend walkthrough.
- **[PHASE_7_THREAT_INTEL_AND_VENDOR_ADVISORIES.md](docs/PHASE_7_THREAT_INTEL_AND_VENDOR_ADVISORIES.md)** — Lawful dark-web/leak leads, IOC reputation, vendor advisories & OSS license risk tracking (Workstreams D, E, F).
- **[PHASE_8_BENCHMARK_AND_OPERATIONS.md](docs/PHASE_8_BENCHMARK_AND_OPERATIONS.md)** — Controlled AI-vs-Baseline benchmarks, SLA remediation tickets, SIEM CEF/JSON & Jira/ServiceNow webhooks, and RBAC audit trail (Workstreams G & H).
- **[PHASE_9_MOBILE_RESPONSIVENESS_GUIDE.md](docs/PHASE_9_MOBILE_RESPONSIVENESS_GUIDE.md)** — Mobile (`360px`–`430px`), tablet (`768px`–`1024px`), and desktop responsive breakpoint system, mobile slide-over nav drawer, and Chrome DevTools verification steps.

---

## Running Tests Locally

```powershell
# Backend unit + integration suite (42 tests)
cd backend
.\.venv\Scripts\python.exe -m pytest -v

# Reproducible AI-vs-Baseline controlled evaluation benchmark
cd ..
backend\.venv\Scripts\python.exe scripts\run_benchmark.py

# End-to-end 14-point API & funnel smoke check
backend\.venv\Scripts\python.exe scripts\verify_e2e.py --in-process

# Frontend TypeScript & production build check
cd frontend
npm run typecheck
npm run build
```
