# AegisGraph — Phase 4: Supply-Chain Graph, What-If Breach Simulator, B-RISC Risk & Drift Guide

Welcome to **Phase 4 of AegisGraph** for **AU Small Finance Bank** (AUreka Hackathon — Use Case 4).

Phases 1–3 gave the bank a complete, AI-verified inventory of external assets, environments, Shadow APIs, software stacks, and exploitable CVEs. Phase 4 connects all of those pieces into a **living Attack Surface Graph** and answers four executive security questions:
1. **Who is in our 3rd-party and hidden 4th-party software supply chain?**
2. **What happens if a vendor gets hacked tomorrow?** *(Interactive What-If Breach Simulator)*
3. **Out of dozens of findings, which exact risk should our SOC fix #1 today — and why?** *(Transparent 5-factor B-RISC model)*
4. **What changed on our attack surface since yesterday's scan?** *(Continuous Scan-Diff Drift Engine)*

---

## 1. How 3rd-Party & 4th-Party Supply-Chain Attacks Happen in Banking (Magecart)

Modern bank websites rarely run only the bank's own code. When a customer opens `netbanking.aubank.in` or `aubank.in`, their browser automatically downloads JavaScript widgets from **3rd-party vendors** (live-chat widgets like Freshchat, payment checkout SDKs like Razorpay, analytics like Google Tag Manager). Worse yet, those 3rd-party vendors often load code from **4th-party CDNs and open-source hosts** (`cdnjs.cloudflare.com`, `cloudfront.net`) that the bank has **no direct contract with**.

### What Is a Magecart / Compromised JS SDK Attack?
If attackers compromise a 4th-party CDN or a 3rd-party chat widget and inject 10 lines of malicious JavaScript:
- Every customer browser visiting `netbanking.aubank.in` executes that attacker code **inside the bank's trusted DOM** — bypassing the bank's server-side Akamai WAF completely!
- The injected script silently skims login credentials, OTPs, or credit-card numbers and sends them to an attacker server.

```mermaid
flowchart LR
    FP["4th-Party CDN\ncdnjs.cloudflare.com\n(Compromised Upstream)"] -- "Transitive Dependency\n(DEPENDS_ON)" --> TP["3rd-Party Chat Widget\nwchat.freshchat.com\n(Missing SRI Hash!)"]
    TP -- "Loaded via <script>\n(HOSTS_SCRIPT)" --> NB["Production Portal\nnetbanking.aubank.in"]
    TP -- "Loaded via <script>\n(HOSTS_SCRIPT)" --> WEB["Production Site\naubank.in"]
    NB -- "EXPOSES_API" --> API1["/api/v1/session/keepalive\n(Session Cookie)"]
    WEB -- "EXPOSES_API" --> API2["/api/v2/leads/quick-apply\n(Customer Lead PII)"]
```

### How SRI & Strict CSP Mitigate Supply-Chain Script Tampering
1. **Subresource Integrity (SRI):** Adding `integrity="sha384-<hash>"` and `crossorigin="anonymous"` to a `<script>` tag forces the customer's browser to check the cryptographic fingerprint of the downloaded JavaScript before running it. If a hacker tampers with even **one single character** on a 3rd-party or 4th-party CDN, the browser refuses to execute the script!
2. **Strict Content-Security-Policy (`script-src` & `connect-src`):** Removing `'unsafe-inline'`, `'unsafe-eval'`, and wildcards (`*`) blocks unauthorized inline scripts and stops stolen form data from being exfiltrated to unknown attacker domains.

AegisGraph's [`vendor_mapper.py`](../backend/app/services/supply_chain/vendor_mapper.py) passively inspects every `<script>`, `<link>`, `<iframe>`, `CSP`, `CNAME`, `MX`, and `SPF` record, resolves 1 hop further to map **4th-party transitive dependencies**, and flags missing SRI + permissive CSP on Production portals with exact HTML tag evidence.

---

## 2. Transparent Banking Risk Prioritization: The B-RISC Formula

Instead of an opaque "Red/Yellow/Green" rating, AegisGraph scores every actionable finding (CVE, Exposed Non-Prod Portal, Leaked Shadow API, or High-Risk Supply-Chain Vendor) on a transparent **0–100 B-RISC scale**:

$$\text{B-RISC} = 0.25(\text{Exploitability}) + 0.25(\text{Business Criticality}) + 0.20(\text{Exposure}) + 0.15(\text{Edge/WAF Gap}) + 0.15(\text{Confidence})$$

### Worked Numeric Example (Verifiable by Hand)

Suppose AegisGraph finds an **actively exploited CISA KEV vulnerability** (`CVE-2023-44487`, EPSS `94.1%`) on an unshielded banking portal with no WAF:

| B-RISC Factor | Weight | Raw Sub-Score (0–100) | Weighted Points | Plain-English Reason |
|---|---:|---:|---:|---|
| **Exploitability** | `0.25` | `90.0` | `22.50` | CISA KEV = True, EPSS 94.1%, AI verdict `Likely Exploitable` |
| **Business Criticality** | `0.25` | `96.0` | `24.00` | Production NetBanking / customer-facing banking portal |
| **Exposure** | `0.20` | `80.0` | `16.00` | Publicly reachable on internet + shadow exposure |
| **Edge / WAF Gap** | `0.15` | `88.0` | `13.20` | No edge WAF/CDN + missing CSP header |
| **Confidence** | `0.15` | `92.0` | `13.80` | Two-Stage AI Judge confidence 92% |
| **TOTAL B-RISC** | **1.00** | — | **`89.50` (Critical)** | Ranked #1 in `/api/v1/risk/prioritized` |

**Severity Tiers:** `Critical` (`>= 80`), `High` (`65–79.9`), `Medium` (`45–64.9`), `Low` (`< 45`).

---

## 3. How the What-If Breach Simulator & Continuous Drift Engine Work

### What-If Breach Simulator (`attack_graph.py`)
1. Every scan materializes typed edges into PostgreSQL's `dependency_edges` table (`OWNS`, `EXPOSES_API`, `RUNS_TECH`, `HAS_CVE`, `HOSTS_SCRIPT`, `DEPENDS_ON`, `ROUTES_VIA`) and loads them into **NetworkX** (zero extra database server needed; clean `GraphStoreAdapter` hook ready for Neo4j if desired later).
2. When an analyst calls `POST /api/v1/graph/{org_id}/simulate-breach` with any **4th-party CDN, 3rd-party SDK, CVE, or asset** (for example, `cdnjs.cloudflare.com`), AegisGraph builds a directed **compromise-propagation graph** (`4th-Party -> 3rd-Party -> Bank Asset -> Bank API`), computes all reachable blast-radius nodes and simple attack paths, ranks every path by **Business Criticality**, and generates an executive **impact narrative** plus a concrete **remediation playbook**.

### Continuous Monitoring & Scan-Diff Drift Engine (`drift_engine.py`)
Every time a new scan completes (manually or via the periodic `MonitoringScheduler` hook), `DriftEngine` compares the current scan's `asset_snapshots` against the immediately preceding completed scan and creates auditable `drift_events` ("What Changed Today") across 9 categories:
- `NEW_ASSET` & `NEW_SHADOW_ASSET` — Brand-new domains or uninventoried shadow subdomains appearing overnight.
- `EXPOSED_NON_PROD` — A UAT, QA, Dev, or Sandbox portal newly exposed on the public internet.
- `NEW_API` — New REST/GraphQL/SOAP endpoints (especially `Internal-Leaked` Shadow APIs).
- `TECH_VERSION_DRIFT` — Software version shifts (e.g., `nginx 1.18.0 -> 1.20.1`).
- `NEW_CVE` — Newly detected actionable vulnerabilities.
- `CERT_EXPIRING` — TLS certificates crossing below `30 days` to expiry.
- `NEW_THIRD_PARTY` — Newly injected external scripts or vendors (such as `cdn.segment.com`).
- `CSP_WEAKENED` — `Content-Security-Policy` removed or weakened with `'unsafe-inline'` or `*`.

---

## 4. Step-by-Step Commands: Two-Scan Drift Diff Test & Breach Simulation

### Step 1: Rebuild & Start Docker (Applies Migration `0004` Automatically)

```powershell
docker compose up --build -d
curl.exe -s http://localhost:8000/health
```

### Step 2: Register AU Bank & Run Baseline Scan #1

```powershell
curl.exe -s -X POST http://localhost:8000/api/v1/organizations `
  -H "Content-Type: application/json" `
  -d '{
    "name": "AU Small Finance Bank",
    "primary_domains": ["aubank.in"],
    "allowed_scope": ["aubank.in", "*.aubank.in"],
    "known_inventory": ["aubank.in", "netbanking.aubank.in", "api.aubank.in"],
    "expected_tls_orgs": ["AU Small Finance Bank Limited"],
    "brand_favicon_hashes": ["-1492837461"]
  }'
```

Run **Baseline Scan #1** (replace `<ORG_ID>` with the returned UUID):
```powershell
curl.exe -s -X POST http://localhost:8000/api/v1/scans/start `
  -H "Content-Type: application/json" `
  -d '{
    "org_id": "<ORG_ID>",
    "mode": "snapshot_replay",
    "target_domains": ["aubank.in"]
  }'
```

### Step 3: Inspect the Full Attack Surface Graph & Simulate a 4th-Party Breach

Fetch the full NetworkX graph (`nodes`, `edges`, `stats`):
```powershell
curl.exe -s "http://localhost:8000/api/v1/graph/<ORG_ID>"
```

Run the **What-If Breach Simulator** on 4th-party CDN `cdnjs.cloudflare.com`:
```powershell
curl.exe -s -X POST "http://localhost:8000/api/v1/graph/<ORG_ID>/simulate-breach" `
  -H "Content-Type: application/json" `
  -d '{"vendor_or_node_id": "cdnjs.cloudflare.com"}'
```

Expected highlights in the breach simulation JSON:
- `simulated_entry_node`: `Cloudflare cdnjs (cdnjs.cloudflare.com)` (`tier: "4th-Party"`).
- `blast_radius_summary`: cascades through `wchat.freshchat.com` (`3rd-Party`) to **2 Production portals** (`netbanking.aubank.in` and `aubank.in`) and their exposed APIs.
- `attack_paths[0]`: ranked #1 by business criticality (`>= 95.0`) tracing `cdnjs.cloudflare.com -> wchat.freshchat.com -> netbanking.aubank.in -> API`.
- `remediation_playbook`: instructs teams to pin SHA-384 SRI `integrity` attributes on the impacted Production portals and tighten CSP `script-src`.

### Step 4: Inspect the B-RISC Prioritized Risk Queue

```powershell
curl.exe -s "http://localhost:8000/api/v1/risk/prioritized?org_id=<ORG_ID>&limit=10"
```

Every ranked item returns `rank`, `brisc_score`, `severity_tier`, and all 5 factors inside `score_breakdown.factors`.

### Step 5: Run Day-2 Scan #2 (`drift_demo`) & Inspect "What Changed Today"

Trigger a second scan simulating overnight external drift (a new exposed QA portal `qa-upi.aubank.in`, `nginx` version shift, weakened CSP on `netbanking.aubank.in`, newly injected `cdn.segment.com` script, and a new shadow API):

```powershell
curl.exe -s -X POST http://localhost:8000/api/v1/scans/start `
  -H "Content-Type: application/json" `
  -d '{
    "org_id": "<ORG_ID>",
    "mode": "snapshot_replay",
    "target_domains": ["aubank.in"],
    "snapshot_variant": "drift_demo"
  }'
```

Query the **"What Changed Today" Drift Timeline**:
```powershell
curl.exe -s "http://localhost:8000/api/v1/drift/<ORG_ID>"
```

Or re-run a manual scan comparison at any time:
```powershell
curl.exe -s -X POST "http://localhost:8000/api/v1/drift/<ORG_ID>/diff"
```

### Step 6: Run the Automated Phase 1–4 Pytest Suite

```powershell
docker compose exec backend pytest -v
```

Or locally from `backend/`:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
