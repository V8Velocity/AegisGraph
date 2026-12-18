# AegisGraph — Final Pre-Submission QA & Stabilization Report

- **Date:** 2026-12-18
- **Build Under Test:** Next.js `15.2.4` frontend (`http://localhost:3000`) + FastAPI async backend (`http://localhost:8000`) + PostgreSQL 16 + Redis 7 via Docker Compose
- **Dataset Used:** Bundled synthetic authorized banking sandbox (`demo-bank.sandbox.local`, Day-1 Baseline + Day-2 Drift snapshots). **Zero external scans or real targets were contacted.**
- **Scope:** Strictly targeted final polish of the 6 specified items with zero redesign, zero new dependencies, zero backend/scanning-engine modifications, and zero fabricated metrics.

---

## 1. Changes Implemented

### 1.1 Demo and Live Data Consistency
- **Files:** `frontend/src/components/HistoricalChangesChart.tsx`, `frontend/src/app/page.tsx`, `frontend/src/components/AttackGraphCanvas.tsx`, `frontend/src/app/graph/page.tsx`
- **What Changed:**
  - Passed `dataSource` (derived dynamically from `classifyDataSource(selectedOrg, latestScan, scanMode)`) into `HistoricalChangesChart`.
  - Replaced hardcoded `"DELTA ACROSS 2 REAL SCANS (NO INTERPOLATION)"` with dynamic labels:
    - Synthetic Demo mode: **`"DELTA ACROSS 2 DEMO SNAPSHOTS (NO INTERPOLATION)"`**, eyebrow **`"HISTORICAL CHANGES · 2 DEMO SNAPSHOTS"`**, and point labels **`Snapshot #1` / `Snapshot #2`**.
    - Live Passive mode: **`"DELTA ACROSS N LIVE SCANS (NO INTERPOLATION)"`**, eyebrow **`"HISTORICAL CHANGES · N LIVE SCANS"`**, and point labels **`Scan #1` / `Scan #2`**.
  - Updated single-baseline helper text so synthetic demo mode never calls snapshot diffs `"real historical deltas"`.
  - Updated KPI #5 (`Recent Drift Alerts`) sub-label dynamically (`"Day-1 vs Day-2 demo diff"` in synthetic demo mode vs. `"Latest scan-over-scan diff"` in live mode).
  - Surfaced the active data-source short badge (`SYNTHETIC DEMO` / `LIVE PASSIVE`) directly inside `/graph` Fullscreen Presentation Mode as well.

### 1.2 Triage Percentage Correction
- **Files:** `frontend/src/lib/formatters.ts`, `frontend/src/app/page.tsx`
- **Root Cause Identified:** The `Actionable CVEs` KPI card on `/` previously displayed `noiseReductionBadge` (`-95%` from the raw-banner funnel `186 -> 10`) with the misleading label `"-95% triaged"`.
- **What Changed:**
  - Added `calculateTriageCompletionPercent(totalFindings, manualReviewCount, decimals = 1)` in `formatters.ts` implementing:
    $$\text{Triage Completion} = \frac{\text{Total Findings} - \text{Manual Review Findings}}{\text{Total Findings}} \times 100$$
  - Guards against `total <= 0`, `NaN`, `Infinity`, out-of-range inputs, and `-0.0%` via `isValidNumber()` and `normalizeZero()`.
  - Verified dynamically against live synthetic demo records (`29` total vulnerability findings, `5` manual review findings): produces **`82.8% triaged`** (`((29 - 5) / 29) × 100 = 82.7586... -> 82.8%`).
  - Separated triage completion (`82.8% triaged`) from raw-banner funnel reduction (`-94.6% funnel`, shown distinctly on the secondary line).
  - Added an `Info` indicator and descriptive hover tooltip on the `Actionable CVEs` card displaying the exact live formula breakdown and explaining that triage completion and raw-banner noise reduction are separate metrics.

### 1.3 Vendor Count Consistency
- **Files:** `frontend/src/app/page.tsx`, `frontend/src/app/supply-chain/page.tsx`
- **What Changed:**
  - Renamed the dashboard KPI card from `"Third-Party Vendors"` to **`"Total Vendors"`**.
  - Computed `thirdPartyCount`, `fourthPartyCount`, `uniqueCount`, and `totalEndpoints` dynamically using the shared `groupThirdPartyVendors()` helper.
  - Verified dynamically against live synthetic demo records: displays **`16`** unique vendors with explicit breakdown underneath:
    - Line 1: **`12 3rd-party · 4 4th-party`**
    - Line 2: **`29 observed endpoints`**
  - Upgraded the Overview Vendor Dependency Summary header strip from 3 to 4 columns (`Total: 16`, `3rd-Party: 12`, `4th-Party: 4`, `No SRI`) and updated `/supply-chain` header label to `TOTAL VENDORS: 16 (29 endpoints)` | `3RD-PARTY: 12` | `4TH-PARTY: 4`.

### 1.4 Graph Readability & Presentation Mode Polish
- **Files:** `frontend/src/components/AttackGraphCanvas.tsx`, `frontend/src/app/graph/page.tsx`
- **What Changed:**
  - Increased node card width (`284px -> 308px`), height (`96px -> 104px`), horizontal column spacing (`colX = [48, 478, 918, 1368, 1808]`, 430–450px gap), and vertical row spacing (`146px` focused / `132px` full) to eliminate any label or card overlap.
  - Increased node typography legibility (`text-[16px]` primary label, `text-[12px]` subtitle, `text-[10.5px]` badges) for conference projectors.
  - Added a high-contrast hover tooltip on every node showing the complete untruncated hostname/endpoint/vendor name, category tag, risk score, and subtitle.
  - Sharpened contrast between active vs. unselected nodes (`opacity: 0.22` + `saturate(0.45)` on dimmed nodes vs. crisp `ring-2 ring-white/80` on selected nodes and glowing coral `#FF4D2E` on blast-radius nodes, with z-index prioritization).
  - Optimized initial zoom & fit-view framing (`padding: 0.11`, `maxZoom: 1.22` standard; `padding: 0.09`, `maxZoom: 1.4` in Presentation Mode; `minZoom: 0.18`), synchronized the `Reset` button framing, and preserved all existing graph relationships and Fullscreen/Minimap/Zoom/Legend controls.

### 1.5 API Inventory Duplicate Display (Non-Destructive Grouping)
- **Files:** `frontend/src/lib/formatters.ts`, `frontend/src/app/apis/page.tsx`, `frontend/src/app/page.tsx`
- **Root Cause Identified:** Two CSP-header endpoints (`https://cards-api.demo-bank.sandbox.local` and `https://openbanking.demo-bank.sandbox.local`) appeared twice in the 24 stored API observations because two distinct bank portals referenced each host in their `Content-Security-Policy` headers.
- **What Changed:**
  - Added shared `groupApiEndpoints(apis)` in `formatters.ts` grouping only identical records (`protocol + http_method + endpoint_url + api_version + auth_mechanism + exposure_level + is_shadow_api`) while keeping all distinct methods, versions, auth schemes, exposure levels, and shadow/documented variations separate.
  - Preserved 100% of original records untouched (`records: APIItem[]`), displaying a **`2 observations`** badge on grouped rows.
  - Expanding a grouped row on `/apis` displays **every preserved original evidence source** (`Source #1`, `Source #2`, each with its own confidence score, summary, CSP directive / JS bundle URL, line number, and code/header excerpt).
  - Clicking **Evidence** passes all preserved observations and full underlying record payloads into the `EvidenceDrawer`.
  - Wired `groupApiEndpoints()` on `/` as well so dashboard totals (`22 unique APIs (24 obs)`, `15 shadow APIs · 5 leaked`) match `/apis` (`UNIQUE APIS: 22 (24 obs)`, `SHADOW: 15`, `INTERNAL-LEAKED: 5`, `OPENAPI DOC: 7`) with 100% parity.

### 1.6 Final UI Quality Check
- Updated all 5 Overview KPI cards to a clean two-line metadata layout (`meta` + `subMeta`) with descriptive tooltips so vendor breakdowns (`12 3rd-party · 4 4th-party` / `29 observed endpoints`) and triage figures (`4 CISA KEV · 82.8% triaged` / `5 manual review of 29 · -94.6% funnel`) remain readable without truncation across `1366x768`, `1440x900`, and `1920x1080`.
- Confirmed zero stale `"REAL SCAN"` or `"Third-Party Vendors"` KPI labels remain anywhere in `frontend/src/`.

---

## 2. Automated Tests & Verification Actually Executed

Only tests and checks that were actually executed after the final edits are reported below:

| Check | Exact Command Executed | Result |
| --- | --- | --- |
| **TypeScript Static Typecheck** | `Set-Location frontend; npm run typecheck` (`tsc --noEmit`) | **PASS** — Exit code `0`, 0 errors |
| **Stale Label Audit** | PowerShell `Select-String` across `frontend\src` for `REAL SCAN`, `real historical`, `noiseReductionBadge`, `Third-Party Vendors` | **PASS** — 0 stale UI labels remaining |
| **Backend Automated Test Suite** | `Set-Location backend; .\.venv\Scripts\python.exe -m pytest -v` | **PASS** — **36 passed, 0 failed** in `8.19s` |
| **End-to-End Suite (In-Process ASGI + SQLite)** | `backend\.venv\Scripts\python.exe scripts\verify_e2e.py --in-process` | **PASS** — **14 passed, 0 failed** |
| **Production Build & Container Redeploy** | `docker compose up -d --build frontend` (executes `next build`) | **PASS** — Compiled, type-checked, generated all `11/11` static routes cleanly; all 4 containers Up/Healthy |
| **End-to-End Suite (Live Docker Stack)** | `backend\.venv\Scripts\python.exe scripts\verify_e2e.py --base-url http://localhost:8000` | **PASS** — **14 passed, 0 failed** (synthetic sandbox only; unauthorized domain blocked with HTTP 403) |
| **Live SSR Route & Redirect Verification** | `Invoke-WebRequest` against `http://localhost:3000` | **PASS** — `HTTP 200` (`ssrError=False`) on `/`, `/graph`, `/assets`, `/apis`, `/vulnerabilities`, `/supply-chain`, `/drift`; `HTTP 307` on `/cves` -> `/vulnerabilities` |
| **Live Dynamic Metric Math Verification** | Live REST calculation against `http://localhost:8000/api/v1/*` | **PASS** — `Triage: total=29, manual=5, completion=82.8%`; `Vendors: unique=16 (3rd=12, 4th=4, endpoints=29)`; `APIs: unique=22 (raw=24, dupGroups=2)` |

---

## 3. Remaining Limitations

1. **Automated Browser Rendering / Console Capture Not Executed:** Live Chrome DevTools attachment was unavailable on this host (`DevToolsActivePort` absent because Chrome remote debugging was not active). Consequently, visual layout rendering at `1366x768`, `1440x900`, and `1920x1080`, interactive hover tooltip appearance, and runtime browser-console output were verified via static code/CSS inspection, TypeScript compilation, production bundling, and live SSR responses—not via an automated headless browser runner. A quick 60-second manual Chrome check (`http://localhost:3000` with `F12` Console open) is recommended before the live pitch.
2. **No Frontend Automated Test Runner Configured:** `frontend/package.json` contains `typecheck` and `build`, while `npm run lint` prompts interactively because `.eslintrc.json` is not configured, and no Playwright/Vitest suite exists in the repository.
3. **Google Fonts Offline Fallback:** If the presentation venue has no internet access, typography gracefully falls back to system sans/monospace fonts without breaking layout or blocking rendering.
4. **Live `.env` Allowlist Reminder:** Before presenting, verify [.env](file:///d:/HT/AegisGraph/.env#L31) contains only domains you are explicitly authorized to scan passively (keep `DEFAULT_SCAN_MODE=snapshot_replay` and the navbar mode toggle on `Demo` unless demonstrating an authorized domain such as `example.com`).
