# AegisGraph — Phase 5: Swiss-Editorial UI/UX Design & Frontend Guide

Welcome to **Phase 5 of AegisGraph** — the Next.js 15 App Router web application built for **AU Small Finance Bank** (AUreka Hackathon — Use Case 4).

Instead of a generic dark-gray SaaS dashboard or cliché neon-green terminal, AegisGraph uses an unmistakable **Swiss-Editorial Enterprise AI aesthetic** inspired directly by [nextdoorai.in](https://nextdoorai.in/): pure white editorial canvases alternating with deep Royal Cobalt intelligence bands, razor-sharp `1px` hairlines, generous architectural breathing room, and decisive Vermilion Coral highlights reserved strictly for high-signal security risks.

---

## 1. Design System (Exact Tokens, Typography & Visual Motifs)

### Color Palette & Alternating Architectural Rhythm
| Token | Hex / Value | Purpose |
|---|---|---|
| **Primary Light Canvas** | `#FFFFFF` | Editorial hero, B-RISC priorities, inventory workspaces |
| **Subtle Ice Surface** | `#F7F9FC` | Filter ribbons, evidence detail cards, drift timeline section |
| **Deep Royal Cobalt Band** | `#0038A8` -> `#002270` | 5 CISO Questions telemetry strip, CVE Noise-Reduction Waveform, Attack Surface Graph canvas, command banners |
| **Translucent Cobalt Glass Discs** | `#002B80`, `#1D4ED8`, `#0B1F5E` | Layered radial glass spheres & dotted constellation motif in hero and bottom banner |
| **Primary Ink (on White)** | `#0A1628` | Headlines, hostnames, high-contrast body text |
| **Muted Slate (on White)** | `#4A5B75` | Secondary descriptions, timestamps, metadata labels |
| **Text on Cobalt** | `#FFFFFF` & `#B8CCF0` | Crisp white values with soft Ice Blue labels & indices |
| **High-Signal Alert Accent** | `#FF4D2E` (**Vermilion Coral**) | Used sparingly for noise-reduction headline (`-57.1%`), CISA KEV badges, Shadow Asset/API alerts, Breach Simulation blast radius & animated attack paths |
| **Architectural Hairlines** | `rgba(10, 22, 40, 0.10)` / `rgba(255, 255, 255, 0.16)` | Minimal shadows; crisp `1px` rules separating expandable rows and bands |

### Typography Scale
- **Display & Headings — `Plus Jakarta Sans`** (`500`, `600`, `700`, tight `-0.03em` letter-spacing): Oversized section titles (`Attack Surface`, `Blast Radius`, `CVE Noise Reduction`, `Top Priorities Today`).
- **Body — `Inter`** (`400`, `500`, `600`): Plain-English AI Judge rationales, remediation playbooks, and executive narratives.
- **Technical Metadata & Evidence — `JetBrains Mono`** (`400`, `500`, `600`): Numbered section indices (`01 · EXPOSURE`, `02 · SHADOW APIS`), CPE strings, confidence percentages, JS bundle code snippets, and raw `evidence_json`.

### Signature Component Anatomy
1. **Minimalist Sticky Top Bar (`Navbar.tsx`):** Overlapping cobalt-disc wordmark `AegisGraph`, `PASSIVE-ONLY · AUTHORIZED SCOPE` compliance badge, sparse nav links (`Overview`, `Attack Graph`, `Assets`, `APIs`, `CVEs`, `Supply Chain`, `Drift`), `Demo Snapshot` / `Live Passive` toggle, and one high-contrast `#0038A8` pill CTA **`Run Passive Scan`** (shifting to `#FF4D2E` while scanning).
2. **Translucent Overlapping Cobalt Glass Discs (`CobaltGlassDiscs.tsx`):** Layered SVG radial-gradient cobalt spheres with rim highlights and constellation nodes framing the Hero strip and Bottom Command Banner.
3. **Ultra-Thin Vertical-Bar Telemetry Waveform (`TelemetryWaveform.tsx`):** 64 ultra-thin bars sculpted across the 4 CVE triage stages on Deep Royal Cobalt with an oversized Vermilion Coral headline metric floating above the peak.
4. **Hairline Expandable Rows (`+` / `−`) & Slide-Over Evidence Drawer (`EvidenceDrawer.tsx`):** Every table row opens inline details cleanly and provides a one-click **`Evidence`** drawer showing confidence progress, highlighted `#0A1628` JS/HTML code excerpts, remediation advice, and copyable raw JSON.

---

## 2. Page-by-Page Map & Backend API Bindings

| Frontend Route | Workspace Purpose | Powered by FastAPI Endpoints |
|---|---|---|
| **`/`** | **Executive Command Overview**: Scope selector, `Load Demo Snapshot` / `Run Day-2 Drift Diff`, Cobalt Glass Discs Hero, 5 CISO Questions Band, Top 5 B-RISC Priorities with 5-factor stacked bar, CVE Noise-Reduction Waveform, and "What Changed Today" Drift Feed | `GET /health`, `GET/POST /api/v1/organizations`, `GET /api/v1/scans`, `POST /api/v1/scans/start`, `GET /api/v1/assets`, `GET /api/v1/environments/summary`, `GET /api/v1/apis`, `GET /api/v1/vulnerabilities`, `GET /api/v1/vulnerabilities/triage-funnel/{scan_id}`, `GET /api/v1/graph/{org_id}/supply-chain`, `GET /api/v1/risk/prioritized`, `GET /api/v1/drift/{org_id}` |
| **`/graph`** | **Interactive Attack Surface Graph & What-If Breach Simulator**: Deep-cobalt React Flow canvas, layer filters, one-click vendor/node breach simulation illuminating blast radius in Vermilion Coral (`#FF4D2E`), ranked attack paths, remediation playbook, and node/edge evidence inspector | `GET /api/v1/graph/{org_id}`, `POST /api/v1/graph/{org_id}/simulate-breach` |
| **`/assets`** | **Assets & Shadow Assets**: Environment pills (`Production`, `UAT`, `QA`, `Development`, `Testing`, `Sandbox`), `Shadow Only`, `Exposed Non-Prod`, confidence slider, ASN/TLS/WAF metadata, 5-signal attribution breakdown | `GET /api/v1/assets` |
| **`/apis`** | **API & Shadow API Inventory**: Protocol pills (`REST`, `GraphQL`, `SOAP`), `Shadow APIs Only`, Auth & Exposure filters, expandable dark-navy **JS bundle filename, line number & code snippet** forensic cards | `GET /api/v1/apis` |
| **`/vulnerabilities`** | **Vulnerability Intelligence & AI Judge**: AI Verdict filters (`Likely Exploitable`, `Needs Manual Review`, `Mitigated by Edge/WAF`, `Likely False Positive`), `CISA KEV Only`, `Min EPSS %` slider, AI reasoning, mitigating controls & remediation | `GET /api/v1/vulnerabilities` |
| **`/supply-chain`** | **3rd-Party & 4th-Party Supply Chain**: Tier filters (`3rd-Party` vs `4th-Party`), risk scores, `MISSING SRI` / `PERMISSIVE CSP` badges, HTML `<script>` evidence, and direct **`Simulate Breach ->`** jump into `/graph?simulate=<domain>` | `GET /api/v1/graph/{org_id}/supply-chain` |
| **`/drift`** | **Continuous Drift Timeline**: Filter by drift `event_type` & `severity`, side-by-side `Before` vs `After` JSON diffs, `Run Day-2 Drift Scan`, and `Recompute Diff` | `GET /api/v1/drift/{org_id}`, `POST /api/v1/drift/{org_id}/diff` |

---

## 3. How the Attack Surface Graph & What-If Breach Simulator Work Under the Hood

1. **SSR-Safe React Flow (`@xyflow/react`) + Deterministic Swiss 5-Column Layout:** Rather than a chaotic hairball force layout, [`AttackGraphCanvas.tsx`](../frontend/src/components/AttackGraphCanvas.tsx) arranges nodes into five clean architectural columns from left to right:
   `4th-Party CDNs -> 3rd-Party SDKs -> Bank Assets (Prod & Shadow) -> APIs & Technologies -> Verified CVEs`.
2. **One-Click What-If Breach Simulation:**
   - Selecting any supplier (or clicking **`Simulate Breach ->`** from `/supply-chain`, which navigates to `/graph?simulate=cdnjs.cloudflare.com`) triggers `POST /api/v1/graph/{org_id}/simulate-breach`.
   - The backend's NetworkX `AttackGraphService` traverses reverse dependency edges (`4th-Party -> 3rd-Party -> Bank Asset`) and forward exposure edges (`Bank Asset -> API`).
   - React Flow immediately highlights every node in `blast_radius_nodes` with a pulsing Vermilion Coral (`#FF4D2E`) ring, animates every edge in `blast_radius_edges` with dashed coral directional flow, dims unaffected nodes to `20%` opacity, and renders ranked attack paths + an SRI/CSP remediation playbook in the right-hand panel.
3. **Zero-Hallucination Evidence Inspection:** Clicking ANY node or edge displays its exact `confidence_score`, metadata, and raw `evidence_json` directly from PostgreSQL.

---

## 4. Exact Commands to Start & Explore Every Demo Flow

### Option A: Run Full Stack via Docker Compose (PostgreSQL + Redis + FastAPI + Next.js)

```powershell
Copy-Item .env.example .env
docker compose up --build -d
```

Open **http://localhost:3000** (Frontend) and **http://localhost:8000/docs** (FastAPI Swagger).

### Option B: Run Frontend Locally Against Local Backend

1. Start the FastAPI backend on port `8000`:
   ```powershell
   cd backend
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --reload --port 8000
   ```
2. In a second terminal, start the Next.js 15 frontend on port `3000`:
   ```powershell
   cd frontend
   Copy-Item .env.local.example .env.local
   npm install
   npm run dev
   ```
3. Open **http://localhost:3000** in your browser.

### 3-Minute Hackathon Demo Script
1. **Bootstrap & Overview (`/`):** Click **`Bootstrap AU Bank Demo`** (or **`Load Demo Snapshot`**). Watch the 5 CISO Questions band, Top 5 B-RISC priorities (`+` expandable 5-factor bars), and the Deep Cobalt **CVE Noise-Reduction Waveform** (`-57.1% False Positives`) populate live.
2. **Shadow API JS Forensics (`/apis`):** Toggle **`Shadow APIs Only`**, expand `https://uat-api.aubank.in/v1/cards/offers`, and inspect the exact minified `app.a8f31c.min.js` Line 1 code excerpt and `Authorization: Bearer` hint.
3. **AI False-Positive Reduction (`/vulnerabilities`):** Click **`Likely False Positive`** to show how AegisGraph dismisses Ubuntu-backported `nginx 1.18.0` and Windows-only CISA KEV `CVE-2024-4577` on Linux — then switch to **`Likely Exploitable`** to show real actionable threats.
4. **4th-Party Supply-Chain Breach Simulator (`/supply-chain` -> `/graph`):** On `/supply-chain`, click **`Simulate Breach ->`** on **`Cloudflare cdnjs (cdnjs.cloudflare.com)`** (`4th-Party`). Watch the cobalt graph illuminate the cascade through `wchat.freshchat.com` to both Production portals (`netbanking.aubank.in` and `aubank.in`) in Vermilion Coral with an instant SRI + CSP remediation playbook.
5. **Continuous Drift Diff (`/drift`):** Click **`Run Day-2 Drift Scan`**. Watch `NEW_SHADOW_ASSET` (`qa-upi.aubank.in`), `EXPOSED_NON_PROD`, `TECH_VERSION_DRIFT` (`nginx 1.18.0 -> 1.20.1`), `CSP_WEAKENED`, and `NEW_THIRD_PARTY` (`cdn.segment.com`) appear with side-by-side Before/After diffs.
