# AegisGraph — Frontend QA & Presentation Readiness Report

- **Date:** 2026-12-18
- **Environment:** Docker Compose (`aegisgraph-postgres`, `aegisgraph-redis`, `aegisgraph-backend` on `http://localhost:8000`, `aegisgraph-frontend` Next.js 15.2.4 on `http://localhost:3000`)
- **Dataset Tested:** Bundled fictional authorized banking sandbox (`demo-bank.sandbox.local`, 2-scan Day-1 Baseline + Day-2 Drift replay). Zero external scans or real targets were contacted.
- **Verification Scope:** Full frontend static code audit across all 25 TypeScript/React source files, live backend API metric cross-verification, live Next.js SSR route/redirect verification, backend `pytest` suite, in-process and live E2E verification suites, TypeScript compilation, and Docker production build (`next build`).

> **Testing Transparency Notice:** Live headless/DevTools Chrome rendering could not attach during this QA run because Chrome remote debugging was not active (`ENOENT: C:\Users\shiva\AppData\Local\Google\Chrome\User Data\DevToolsActivePort`). Accordingly, **no automated browser-rendered viewport or browser-console checks are claimed as passed**; all responsive, interactive, keyboard, and export defects below were identified through line-by-line component auditing, live API payload inspection, and SSR output verification, and a manual 2-minute pre-demo Chrome verification is included in the Presentation Readiness Checklist.

---

## 1. Issues Discovered

### A. Page Refresh, Navigation & State Persistence
1. **Empty-State Flash on Hard Refresh Across 6 Subpages (High):**
   - `/assets`, `/apis`, `/vulnerabilities`, `/supply-chain`, `/drift`, and `/graph` checked `!selectedOrg` without guarding on `loadingInit`. During initial hydration on page reload (`F5`), `selectedOrg` is briefly `null`, flashing `<EmptyStateBanner />` (`"No passive discovery data yet"`) before organization state resolved.
2. **Selected Organization & Scan Mode Lost on Page Refresh (Medium):**
   - `AegisContext.tsx` held `selectedOrgId` and `scanMode` solely in React memory (`useState`), resetting non-default organization or scan-mode selections on page refresh.
3. **URL Query-Parameter Desync on `/assets` (Medium):**
   - Clicking the **Shadow Assets** KPI card on `/` navigates to `/assets?shadow=true`, initializing `shadowOnly = true`. Clicking **Assets** in the navbar afterward updates the URL to `/assets`, but `useState(initialShadow)` did not re-sync with `searchParams`, leaving `shadowOnly` stuck `true`.
4. **Hardcoded Demo Vendor Target on `/` Footer CTA (Medium):**
   - The **What-If Breach Simulator** footer link on `/` hardcoded `/graph?simulate=cdnjs.cloudflare.com`, which would trigger a `"Node not found"` error toast if another organization without `cdnjs.cloudflare.com` was selected.

### B. Search, Filtering & Empty/Error States
5. **Missing Search Bars on `/vulnerabilities`, `/supply-chain`, and `/drift` (Medium):**
   - Unlike `/assets` and `/apis`, analysts could not text-search CVEs (by CVE ID, hostname, product, or reasoning), supply-chain vendors (by vendor, domain, or impacted asset), or drift events (by title or event type).
6. **Missing Inline `Reset Filters` Recovery in Empty States (Low–Medium):**
   - `/apis`, `/vulnerabilities`, `/supply-chain`, and `/drift` displayed plain text when filters matched 0 rows without an inline **Reset Filters** button. On `/drift`, filtered-empty states instructed users to `"Run Day-2 Drift Scan"` even when events existed.
7. **Graph API Failure Masked as Empty State (Medium):**
   - On `/graph`, any fetch failure from `/api/v1/graph/{org_id}` set `graph = null` and rendered `<EmptyStateBanner />` instead of an actionable error banner with a **Retry** button.

### C. Metric Consistency & Wording
8. **Drift Timeline Sort Order Mismatch Between `/` and `/drift` (Low–Medium):**
   - `/drift` sorted events by severity priority (`Critical -> High -> Medium -> Low`) then timestamp, while `/` fetched the first 6 rows without severity sorting, allowing Row #1 on Overview to differ from Row #1 on Drift.
9. **Overstated `"AI Verdicts"` Label in Donut Toggle (Low):**
   - `RiskDistributionDonut.tsx` labeled its secondary toggle `"AI Verdicts"` / `"SOURCE: TWO-STAGE AI JUDGE"` even when all stored verdicts were computed deterministically locally without a configured LLM key.
10. **Unsafe Optional Field Access in `BriscBreakdownBar.tsx` (Low):**
    - `f.reason` lacked optional chaining (`f?.reason`), risking a runtime `TypeError` if a partial B-RISC factor payload was ever stored.

### D. Graph Visualization Controls & Responsive Layouts (Tablet / Mobile)
11. **Mobile/Tablet Control Dock & MiniMap Collision on `/graph` (High):**
    - On `768px` and `390px` viewports, the bottom-left floating control dock (`rounded-full` with 8 full-text buttons) collided horizontally with the bottom-right `MiniMap`, while the top-left legend (`max-w-[calc(100%-260px)]`) compressed into a narrow vertical column on `390px` mobile.
12. **`Escape` Key Conflict Between Graph Fullscreen & Evidence Drawer (Medium):**
    - When a presenter opened the **Evidence Drawer** while `/graph` was in **Fullscreen Presentation Mode**, pressing `Escape` dismissed BOTH the drawer and fullscreen mode simultaneously.
13. **Horizontal Overflow Risk on Mobile (`390px`) (Medium):**
    - Captured HTML `<script>` snippets in `supply-chain/page.tsx` lacked `overflow-x-auto` and `break-all`.
    - Row action groups across `/`, `/assets`, `/apis`, `/vulnerabilities`, `/supply-chain`, and `/drift` had fixed left padding (`pl-10`/`pl-11`) without `flex-wrap`, risking right-edge clipping on `390px` screens.
    - `ToastBanner.tsx` anchored `right-6` with no `left-4` bound on mobile, and `HistoricalChangesChart.tsx` used `overflow-visible` on SVG labels.
    - Mobile users (`< 640px`) had no visible access to the `Demo | Live` mode indicator because the segmented control was `hidden sm:flex`.

### E. Evidence Panel, Export & Keyboard Accessibility
14. **Evidence Plain-Text Copy & JSON Export Missing Section 07 (Score Breakdown) (Medium):**
    - The Evidence Drawer UI rendered 10 numbered sections (`01`–`10`), but `buildPlainTextSummary()` emitted only 9 numbered sections (omitting `Existing Score Breakdown`) and `handleExportJson()` omitted `score_breakdown`.
15. **Silent Clipboard Failure on Non-HTTPS Demo Hosts (Medium):**
    - `handleCopySummary` and `handleCopyJson` relied exclusively on `navigator.clipboard.writeText` with an empty `catch {}` block, failing silently on non-HTTPS LAN demo URLs.
16. **Keyboard & Screen-Reader Accessibility Gaps (Medium):**
    - Missing global `:focus-visible` outline in `globals.css`.
    - Missing `"Skip to main content"` link and `#main-content` landmark in `layout.tsx`.
    - Missing `aria-current="page"` and `<nav aria-label>` in `Navbar.tsx`.
    - Missing `aria-expanded` on expandable accordion rows across all 6 table pages, missing `aria-pressed` on filter/mode toggle buttons, missing `aria-label` on search inputs, sliders, and filter selects, and missing `role="status"` / `aria-live="polite"` on `ToastBanner.tsx`.

### F. Tooling Configuration Observation
17. **Interactive ESLint Prompt (`npm run lint`) (Low):**
    - `frontend/` has no `.eslintrc.json` file; running `npm run lint` launches Next.js's interactive ESLint setup prompt instead of executing non-interactive lint checks.

---

## 2. Issues Resolved

All **16 frontend code defects** above were fixed cleanly without altering any backend security/scanning logic or fabricating data:

| Area | Files Updated | Summary of Fix |
| --- | --- | --- |
| **Page Refresh & Persistence** | `frontend/src/context/AegisContext.tsx`, `assets/page.tsx`, `apis/page.tsx`, `vulnerabilities/page.tsx`, `supply-chain/page.tsx`, `drift/page.tsx`, `graph/page.tsx` | Persisted `selectedOrgId` & `scanMode` safely in `sessionStorage`; gated all 6 subpages on `loadingInit` so skeleton loaders render on reload instead of flashing `EmptyStateBanner`. |
| **Routing & Dynamic Links** | `frontend/src/app/assets/page.tsx`, `frontend/src/app/page.tsx`, `frontend/src/app/graph/page.tsx` | Synced `/assets` `shadowOnly`/`exposedOnly` with `searchParams` updates; wired `/` Breach Simulator footer link dynamically to the top vendor domain (fallback `/graph`); added dedicated error + `Retry` banner on `/graph`. |
| **Search & Empty-Filter Recovery** | `frontend/src/app/vulnerabilities/page.tsx`, `supply-chain/page.tsx`, `drift/page.tsx`, `apis/page.tsx` | Added standardized `h-9` search inputs to `/vulnerabilities`, `/supply-chain`, and `/drift`; added inline `Reset Filters` buttons to empty-filter states across all 4 pages. |
| **Metric & Label Consistency** | `frontend/src/app/page.tsx`, `components/RiskDistributionDonut.tsx`, `components/BriscBreakdownBar.tsx` | Aligned `/` Recent Changes Timeline severity sorting (`Critical -> High -> Medium -> Low`) with `/drift`; renamed donut tab to `"Triage Verdicts"` / `"TWO-STAGE CVE TRIAGE"`; guarded `f?.reason` with optional chaining. |
| **Graph Controls & Mobile UX** | `frontend/src/components/AttackGraphCanvas.tsx`, `frontend/src/app/graph/page.tsx` | Auto-collapsed minimap & legend on `< 768px` mount; made bottom control dock responsive (`rounded-2xl sm:rounded-full`, icon-compact on mobile) so it never collides with MiniMap; prevented `Escape` from exiting fullscreen while `EvidenceDrawer` is open. |
| **Responsive Layout Hardening** | `globals.css`, `Navbar.tsx`, `ToastBanner.tsx`, `HistoricalChangesChart.tsx`, `page.tsx`, `assets/page.tsx`, `apis/page.tsx`, `vulnerabilities/page.tsx`, `supply-chain/page.tsx`, `drift/page.tsx` | Added `overflow-x: hidden` on body; `overflow-x-auto break-all` on captured `<script>` tags; `flex-wrap` and responsive left padding on row actions; mobile mode toggle pill in `Navbar`; mobile-bounded `ToastBanner`; clipped SVG edge overflow in `HistoricalChangesChart`. |
| **Evidence Export & Clipboard** | `frontend/src/components/EvidenceDrawer.tsx` | Added Section `7. Existing Score Breakdown` to both plain-text Copy Summary (all 10 sections) and Export JSON (`score_breakdown`); added `document.execCommand("copy")` fallback plus toast confirmation on copy and JSON export. |
| **Keyboard & ARIA Accessibility** | `globals.css`, `layout.tsx`, `Navbar.tsx`, `ToastBanner.tsx`, `RiskDistributionDonut.tsx`, `HistoricalChangesChart.tsx`, all 7 page files | Added global `:focus-visible` cobalt ring, `"Skip to main content"` link, `aria-current="page"`, `aria-expanded`, `aria-pressed`, `aria-label` on all inputs/selects/sliders/icon buttons, and `role="status"` / `aria-live="polite"` on toasts. |

---

## 3. Tests Passed (Actually Executed Only)

Every check listed below was executed after the final frontend edits and exited cleanly with zero errors:

| Test Suite / Check | Exact Command Executed | Observed Result |
| --- | --- | --- |
| **Frontend TypeScript Typecheck** | `Set-Location frontend; npm run typecheck` (`tsc --noEmit`) | **PASS** — Exit code `0`, 0 errors |
| **Frontend Production Build (Next.js 15.2.4)** | `docker compose up -d --build frontend` (executes `npm run build` / `next build`) | **PASS** — Compiled successfully, type-checked, generated all `11/11` static routes (`/`, `/_not-found`, `/apis`, `/assets`, `/cves`, `/drift`, `/graph`, `/supply-chain`, `/vulnerabilities`) |
| **Backend Automated Unit & Integration Suite** | `Set-Location backend; .\.venv\Scripts\python.exe -m pytest -v` | **PASS** — **36 passed, 0 failed** in `9.04s` across all 9 test modules (guardrails, collectors, attribution, env classifier, API inventory, tech/CPE/CVE judge, supply chain/graph, B-RISC/drift, Phase 6 sandbox demo) |
| **End-to-End Verification (In-Process ASGI + SQLite)** | `backend\.venv\Scripts\python.exe scripts\verify_e2e.py --in-process` | **PASS** — **14 passed, 0 failed** |
| **End-to-End Verification (Live Docker PostgreSQL + FastAPI)** | `backend\.venv\Scripts\python.exe scripts\verify_e2e.py --base-url http://localhost:8000` | **PASS** — **14 passed, 0 failed** (verified 18->19 asset drift, HTTP 403 allowlist block, 19 assets / 6 shadow, 24 APIs / 17 shadow / 12 JS snippets, 46 technologies, 186->10 triage funnel `-94.6%`, 29 vendor endpoints / 157 graph edges, GTM + 4th-party `cdnjs` blast radius, B-RISC `#1=95.25` exact sum, 9 Day-2 drift events) |
| **Live Frontend SSR Routes & Redirect Check** | PowerShell `Invoke-WebRequest` against `http://localhost:3000` | **PASS** — `HTTP 200` (`skipLink=True`, `ssrError=False`) on `/`, `/graph`, `/assets`, `/apis`, `/vulnerabilities`, `/supply-chain`, `/drift`; `HTTP 307` redirect on `/cves` -> `/vulnerabilities` |
| **Cross-Endpoint Metric Consistency Check** | Live REST queries against `http://localhost:8000/api/v1/*` | **PASS** — Exact parity confirmed: `Assets=19 (Shadow=6)`, `APIs=24 (Shadow=17, Leaked=5)`, `Vulns=29 (6+5+2+16=29, KEV=4)`, `SupplyChain=29 endpoints (24 3P, 5 4P)` grouped via shared `groupThirdPartyVendors()`, `Drift=9`, `Scans=2`, `Graph=148 nodes / 157 edges` |

### Checks Not Passed / Not Executed (Transparent Accounting)
- **`npm run lint` (`next lint`):** Exited with code `1` because `frontend/` has no `.eslintrc.json` configured, triggering an interactive configuration prompt.
- **Automated Live Chrome DevTools Rendering & Console Capture (Desktop `1920x1080`, Laptop `1366x768`, Tablet `768x1024`, Mobile `390x844`):** Not executed programmatically because Chrome remote debugging (`DevToolsActivePort`) was unavailable on the host.

---

## 4. Remaining Limitations

1. **No Automated Browser/DOM Test Harness in Repo:** The repository currently has 36 backend `pytest` tests and a 14-check Python E2E script, but no Playwright/Cypress/Jest frontend test suite. Adding a Playwright smoke test suite post-hackathon would automate viewport and console-error regression checks.
2. **ESLint Configuration Not Initialized:** `frontend/` lacks an `.eslintrc.json`, so `npm run lint` prompts interactively rather than running non-interactively in CI.
3. **Live Browser Visual Check Pending User Launch:** Because Chrome remote debugging was not active, a quick manual open in Chrome at `http://localhost:3000` (with DevTools Console open) is still recommended before stepping onstage to visually confirm zero runtime warnings, font rendering, and projector legibility.
4. **Google Fonts Offline Fallback:** `layout.tsx` loads `Inter`, `Plus Jakarta Sans`, and `JetBrains Mono` from Google Fonts via `<link>`. If the hackathon venue Wi-Fi is completely offline, the browser cleanly falls back to system sans/monospace fonts without blocking rendering, though custom display font metrics will shift slightly.
5. **Graph Performance in Full Topology Mode on Low-Power Mobile Devices:** The `Focused View` (~20–28 nodes) is fast across all devices, while switching to `Full Topology (148 nodes)` renders 148 custom React Flow cards simultaneously, which is intended primarily for laptop/desktop/projector screens.

---

## 5. Presentation Readiness Checklist

Complete this quick **2-minute pre-pitch check** on the presentation laptop before going onstage:

- [ ] **Stack Health:** Confirm all 4 Docker containers are running (`docker compose ps` shows `postgres`, `redis`, `backend`, `frontend` Up/Healthy).
- [ ] **Open Live App:** Visit `http://localhost:3000` in Chrome; confirm `SYNTHETIC DEMO` and `Engine Online` badges appear with `19` External Assets, `6` Shadow Assets, `6` Actionable CVEs, and `9` Recent Drift Alerts.
- [ ] **Console Check:** Press `F12` -> **Console** tab; click through `/`, `/graph`, `/assets`, `/apis`, `/vulnerabilities`, `/supply-chain`, and `/drift` and confirm zero red console errors.
- [ ] **Demo Reset Rehearsal:** Click **Load Banking Demo** once to confirm clean deterministic reset (no duplicate drift rows; `Recent Drift Alerts` remains `9`).
- [ ] **Breach Simulator Rehearsal:** Open `/graph` -> click **Presentation Mode** -> select `cdnjs.cloudflare.com` (4th-Party) -> click **Simulate Breach** -> verify glowing coral blast radius & click **Full Drawer** -> test **Copy Summary**, **Export JSON**, and press `Esc` (verify `Esc` closes the drawer first while keeping Fullscreen active, and a second `Esc` exits Fullscreen).
- [ ] **Evidence Drawer & Provenance Check:** Open **Evidence** on a CVE row on `/vulnerabilities` and confirm all 10 numbered sections render cleanly with the `Deterministic Rule` badge and `SYNTHETIC DEMO` badge.
- [ ] **Projector Resolution Check:** Test browser zoom (`100%` or `90%`) at the venue projector resolution (`1366x768` or `1920x1080`) to ensure the single-line navbar, KPI row, and graph labels are crisp from the back of the room.
- [ ] **Safety Guardrail Discipline:** Keep the top-right mode pill on **Demo** during the presentation unless explicitly demonstrating a passive scan on an authorized allowlisted domain (e.g., `example.com`).
