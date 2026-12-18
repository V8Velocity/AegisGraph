# AegisGraph — Master Study & Hackathon Jury Pitch Guide

This is your single, plain-English study handbook and live demo playbook for presenting **AegisGraph** to the **AU Small Finance Bank (AUreka Hackathon — UC4)** jury.

Everything here is written in crisp, jargon-free English so you can explain any architectural decision, security concept, or line of code with total confidence.

---

## 1. Complete Plain-English Glossary (Every Security & AI Term in AegisGraph)

| Term | Plain-English Meaning | Concrete Example in AegisGraph |
|---|---|---|
| **EASM** *(External Attack Surface Management)* | Continuously discovering and monitoring everything an organization exposes on the public internet from an attacker's point of view. | Finding forgotten subdomains, UAT portals, APIs, and cloud buckets tied to `demo-bank.sandbox.local`. |
| **Passive vs. Active Reconnaissance** | **Passive** only reads public ledgers (CT logs, DNS, normal HTTPS landing page & headers). **Active** runs intrusive port brute-forcing, directory fuzzing, or exploit payloads. | AegisGraph is **100% passive-only**: hard-blocked to `GET`/`HEAD` on ports `80`/`443` with per-domain rate limiting and allowlist enforcement. |
| **Shadow Asset** | A real internet-facing server, subdomain, portal, or S3 bucket belonging to the bank that is **missing from the official IT CMDB inventory**. | `legacy-diwali-campaign.demo-bank.sandbox.local` — forgotten marketing site still live on AWS EC2 with no WAF. |
| **Exposed Non-Prod Asset** | A `UAT`, `QA`, `Development`, `Testing`, or `Sandbox` portal accidentally reachable on the public internet. | `uat-cards.demo-bank.sandbox.local` — exposes `X-Robots-Tag: noindex`, `robots.txt Disallow: /`, no WAF, and a TLS cert expiring in 11 days. |
| **CT Logs (`crt.sh`) & SANs** | Public Certificate Transparency ledgers listing every HTTPS certificate ever issued. **SANs** (*Subject Alternative Names*) list all extra domains covered by one cert. | A certificate for `uat-cards.demo-bank.sandbox.local` listing `demo-bank.sandbox.local` in its SAN proves bank ownership passively. |
| **MurmurHash3 (`mmh3`) Favicon Hash** | A Shodan-compatible 32-bit numeric fingerprint of a website's `/favicon.ico` icon. | `festive-offers` shares the exact brand hash `-1847291042` as `netbanking`, attributing it with high confidence even on a separate cloud host. |
| **ASN** *(Autonomous System Number)* | A unique global ID for a network operator or cloud provider (`AS20940` = Akamai, `AS16509` = AWS, `AS134821` = Bank DC). | Two portals sharing the bank's dedicated `/24` IP block & ASN strongly corroborate ownership. |
| **Shadow API** | A live REST, GraphQL, or SOAP endpoint actively called by web frontends that is **missing from OpenAPI/Swagger documentation**. | `https://uat-cards.demo-bank.sandbox.local/api/v1/cards/limit-override` hardcoded inside minified `main.a91f.min.js`. |
| **CSP** *(Content-Security-Policy)* | An HTTP security header telling the browser which external domains it may load scripts from (`script-src`) or send API calls to (`connect-src`). | Weakening `script-src` with `'unsafe-inline' *` lets attackers inject credential-stealing scripts. |
| **CPE 2.3** *(Common Platform Enumeration)* | Standardized software product + version barcode used by vulnerability databases. | `"nginx/1.18.0 (Ubuntu)"` normalizes to `cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*`. |
| **CVE / CVSS / EPSS / CISA KEV** | **CVE** = flaw ID; **CVSS** = theoretical severity (`0–10`); **EPSS** = real-world 30-day exploit probability (`0–100%`); **CISA KEV** = confirmed actively exploited in the wild right now. | `CVE-2023-44487` has CVSS `7.5`, EPSS `94.1%`, and `is_cisa_kev = True`. |
| **OS-Vendor Backporting** | Linux vendors (Ubuntu/Debian/RHEL) patch CVEs inside older packages *without changing the upstream banner version string*. | Ubuntu's `nginx/1.18.0 (Ubuntu)` carries patch `USN-4968-1`; naive scanners falsely scream "HIGH", while our Two-Stage AI Judge marks it `Likely False Positive`. |
| **3rd-Party vs. 4th-Party Supply Chain** | A **3rd-party** is a vendor the bank loads directly (e.g., Freshchat chat widget). A **4th-party** is an upstream CDN/library that the 3rd-party loads behind the scenes (e.g., `cdnjs.cloudflare.com`). | Compromising 4th-party `cdnjs.cloudflare.com` cascades through `wchat.freshchat.com` into 3 Production banking portals (**Magecart** attack). |
| **SRI** *(Subresource Integrity)* | A cryptographic hash attribute (`integrity="sha384-..."`) on `<script>` tags so browsers block tampered 3rd/4th-party JS files automatically. | Missing SRI on `wchat.freshchat.com` across `netbanking` and `corporate` triggers a High supply-chain risk alert. |
| **B-RISC Score (0–100)** | Our transparent 5-factor Banking Risk Prioritization formula: `0.25(Exploitability) + 0.25(Business Criticality) + 0.20(Exposure) + 0.15(Edge/WAF Gap) + 0.15(Confidence)`. | Every risk displays all 5 weighted contributions so CISO teams see *exactly why* finding #1 outranks #2. |
| **Continuous Drift Detection** | Automated diffing of today's immutable `AssetSnapshot` against yesterday's scan to alert only on meaningful external changes. | Detects newly exposed `uat-cards`, 11-day expiring TLS cert, `nginx` version shift, weakened CSP, and newly injected `cdn.segment.com`. |

---

## 2. End-to-End 6-Phase Architecture & Data Flow

```mermaid
flowchart TD
    UI["Phase 5: Swiss-Editorial Next.js 15 UI (localhost:3000)\nExecutive Overview · Interactive Graph · Assets · APIs · CVEs · Supply Chain · Drift"]
    UI <--> API["FastAPI Async API Layer (localhost:8000/api/v1)"]

    API --> G["Phase 1: Mandatory Banking Guardrail\nTargetAllowlist (DB + Env) · SSRF Blocker · Token Bucket · GET/HEAD Ports 80/443"]
    G -- "Out of Scope / Private IP" --> BLOCK["HTTP 403 Forbidden\nTARGET_NOT_ALLOWED (Zero Packets Sent)"]
    G -- "Authorized Scope" --> P1["Phase 1: Passive Discovery & Attribution\nCT Logs (crt.sh) · Passive DNS · TLS X.509 · mmh3 Favicon\n5-Signal Entity Resolution -> Shadow Assets + Evidence"]

    P1 --> P2["Phase 2: Environment Classifier & API Forensics\nWeighted Softmax (Prod/UAT/QA/Dev/Test/Sandbox) + Exposed Non-Prod\nOpenAPI/robots · Minified JS AST Hunter · CSP Inspector -> Shadow APIs"]

    P2 --> P3["Phase 3: Tech Fingerprinting & Two-Stage AI CVE Judge\nCPE 2.3 Normalizer -> Cached NVD 2.0 + FIRST EPSS + CISA KEV\nStage 1 Backport/OS Filter -> Stage 2 AI Judge (Gemini/OpenAI/₹0 Local)\n~94% False-Positive Reduction Funnel"]

    P3 --> P4A["Phase 4A: 3rd & 4th-Party Supply Chain\nHTML Scripts/SRI · CSP Strictness · DNS/MX/SPF · 1-Hop 4th-Party Resolution"]
    P4A --> P4B["Phase 4B: NetworkX Attack Surface Graph\ndependency_edges -> What-If Breach Simulator + Ranked Attack Paths"]
    P4A --> P4C["Phase 4C: B-RISC Scorer & Continuous Drift Engine\n5-Factor Risk Queue + Scan-over-Scan AssetSnapshot Diffing"]

    P4B --> DB[("PostgreSQL 16 (JSONB)\n+ Redis 7 Threat Cache")]
    P4C --> DB
```

---

## 3. Five-Minute Live Jury Demo Script

Use this exact sequence during your pitch. Every click is deterministic, instant, and backed by live PostgreSQL data.

### Minute 0:00–0:45 — Safety Guardrails & One-Click Sandbox Launch (`/`)
- **Action:** Open **http://localhost:3000**. Point to the top bar badge **`PASSIVE-ONLY · AUTHORIZED SCOPE`** and explain that AegisGraph never runs port scans or intrusive exploits.
- **Action:** Click **`Load Banking Demo (2-Scan Drift)`**.
- **What to say:** *"With one click, we just ran two chronological passive scans (Day 1 Baseline and Day 2 Drift) on our fictionalized authorized banking sandbox (`demo-bank.sandbox.local`) — 19 assets, 24 APIs, 45 technologies, 29 third/fourth-party vendors, and 9 overnight drift alerts."*
- **Bonus Guardrail Proof (10 seconds):** Type `competitor-bank.com` into the Live Passive bar and press Enter — a **Vermilion Coral** toast immediately flashes `TARGET_NOT_ALLOWED` (HTTP 403) proving zero unauthorized packets ever leave the server.

### Minute 0:45–1:45 — Executive 5 CISO Questions & B-RISC Transparency (`/`)
- **Action:** Scroll across the **Deep Royal Cobalt 5 CISO Questions Band** (`19 Assets`, `6 Shadow Assets`, `Verified CVEs`, `29 Supply-Chain Vendors`, `9 Drift Alerts`).
- **Action:** Expand Priority `#01` under **Top Priorities Today (`+`)** to show the visual **5-factor B-RISC bar** (`Exploitability 25% + Criticality 25% + Exposure 20% + WAF Gap 15% + Confidence 15%`).
- **What to say:** *"CISOs hate black-box risk scores. Here, every single point of the 95.3 B-RISC score is broken down transparently with one-click raw evidence."*

### Minute 1:45–2:45 — Shadow APIs & 94% CVE Noise Reduction (`/`, `/apis`, `/vulnerabilities`)
- **Action:** Scroll down to the **Deep Royal Cobalt CVE Noise-Reduction Waveform** showing **`-94.4%`** (`178 raw CVEs -> 104 CPE -> 10 EPSS/KEV -> 10 Verified Actionable`).
- **Action:** Click **`APIs`** in the top bar -> toggle **`Shadow APIs Only`** -> expand `https://uat-cards.demo-bank.sandbox.local/api/v1/cards/limit-override`.
- **What to say:** *"Look at the dark forensic code card: our JS bundle hunter parsed a minified single-line production script (`main.a91f.min.js`, line 1) and caught a leaked UAT backend endpoint complete with its `Authorization: Bearer` hint."*
- **Action:** Click **`CVEs`** -> filter **`Likely False Positive`** -> expand `CVE-2024-4577` (Windows-only CISA KEV dismissed on Linux!) and `CVE-2021-23017` (Ubuntu backport dismissed!).

### Minute 2:45–4:00 — 4th-Party Supply-Chain What-If Breach Simulator (`/supply-chain` -> `/graph`)
- **Action:** Click **`Supply Chain`** -> click **`4th-Party`** -> point out `Cloudflare cdnjs (cdnjs.cloudflare.com)` inherited invisibly through `Freshworks Freshchat (wchat.freshchat.com)` with **`MISSING SRI`** and **`PERMISSIVE CSP`**.
- **Action:** Click **`Simulate Breach ->`** on `cdnjs.cloudflare.com`.
- **What to say:** *"Watch what happens on the Attack Surface Graph: in one click, AegisGraph illuminates the exact Magecart blast radius in Vermilion Coral — showing how compromising one 4th-party CDN cascades through Freshchat straight into **3 Production Banking Portals** (`netbanking`, `corporate`, and the main bank site), complete with ranked attack paths and an instant SHA-384 SRI + CSP remediation playbook."*

### Minute 4:00–5:00 — Continuous "What Changed Today" Drift (`/drift`)
- **Action:** Click **`Drift`** -> expand **`NEW_SHADOW_ASSET`** (`uat-cards.demo-bank.sandbox.local`), **`CERT_EXPIRING`** (`11 days left`), **`CSP_WEAKENED`** (`netbanking` gained `'unsafe-inline' *`), and **`NEW_THIRD_PARTY`** (`cdn.segment.com` injected without SRI).
- **What to say:** *"Security isn't a one-time audit. Every scheduled scan diffs immutable snapshots so the SOC wakes up to a 9-item 'What Changed Today' feed instead of re-reading 500 pages of noise."*

---

## 4. Top 10 Technical Q&A Questions Banking Security Judges Ask

### Q1. How do you guarantee AegisGraph never accidentally scans an unauthorized bank or violates RBI / legal boundaries?
**Answer:** We enforce a **two-layer hard `TargetAllowlist` guardrail** inside `backend/app/core/guardrails.py`. Every outbound collector (`CTCollector`, `DNSCollector`, `HTTPTLSCollector`, `SpecDetector`, `JSASTHunter`) must pass `guardrail.prepare_outbound()` before opening any connection. A target must match **both** the organization's DB `allowed_scope` AND the deployment-level `ALLOWED_TARGETS` environment allowlist. We also block private/loopback/cloud-metadata IPs (`127.0.0.1`, `10.0.0.0/8`, `169.254.169.254`) to stop SSRF, restrict HTTP methods strictly to `GET`/`HEAD` on ports `80`/`443`, and apply per-domain token-bucket rate limiting. Any unauthorized target returns HTTP `403 Forbidden` with zero outbound traffic.

### Q2. What is the difference between passive scanning and active vulnerability scanning, and why is passive-first critical for a bank?
**Answer:** Active scanners (like aggressive Nmap/Nuclei brute-forcing) send thousands of exploit probes per second that trigger WAF lockouts, pollute SIEM logs, or risk degrading live Core Banking / UPI availability. AegisGraph is **passive-first**: it reads public Certificate Transparency logs (`crt.sh`), public DNS records, normal landing HTTPS headers/certificates, and publicly served JavaScript bundles—producing zero impact on banking uptime while still surfacing shadow assets, leaked UAT APIs, and missing SRI/CSP controls.

### Q3. How does your Two-Stage AI Judge prevent LLM hallucinations?
**Answer:** Two safeguards: First, **Stage 1 deterministic filtering** extracts hard observable facts (OS distro tags like `(Ubuntu)`, Windows-only CVE constraints, active Akamai/Cloudflare WAF headers, CSP headers, EPSS & CISA KEV feeds) *before* Stage 2 runs. Second, **Stage 2** enforces a strict Pydantic JSON output schema (`AIJudgeJSONOutput`) with an explicit grounding prompt instructing the model to judge **only** from supplied passive evidence—and when no LLM key is configured, our ₹0 deterministic contextual verifier runs the same auditable rules with zero external dependency.

### Q4. Why do traditional banner scanners generate 70–80% false positives on Linux servers, and how do you solve OS backporting?
**Answer:** Ubuntu, Debian, and RHEL backport security patches into stable packages without incrementing the upstream version number—so `Server: nginx/1.18.0 (Ubuntu)` may already include `USN-4968-1`. Our `cpe_normalizer.py` extracts the distro tag (`os_backport_distro="Ubuntu"`), and Stage 1 flags `os_backport_suspected = True` alongside non-remote attack vectors and OS mismatches (such as dismissing Windows-only CISA KEV `CVE-2024-4577` on a Linux host). That drops 178 raw banner matches down to 10 verified actionable items (**-94.4% noise**).

### Q5. How does AegisGraph align with RBI Master Directions on IT Governance, Outsourcing, and Third-Party Risk Management (TPRM)?
**Answer:** RBI's IT Outsourcing & Cyber Security Framework mandates continuous visibility over **material third-party and sub-contractor (4th-party) dependencies**, timely vulnerability patching, and strict separation of UAT/Dev environments from Production. AegisGraph automates all three: it continuously detects exposed UAT/Dev portals (`is_exposed_non_prod`), maps invisible 4th-party transitive JS/CDN suppliers, quantifies their blast radius on Production portals, and stores immutable `asset_snapshots` + `evidence_json` for RBI audit trails.

### Q6. How would this architecture scale from 20 assets to 10,000+ banking assets and subsidiaries?
**Answer:** Every component is built async-first: SQLAlchemy 2.0 + `asyncpg` on PostgreSQL 16 with composite indexes and `JSONB`, Redis 7 caching for NVD/EPSS/KEV threat intelligence (avoiding redundant external lookups), and an async `MonitoringScheduler` cleanly structured for **Celery Beat / worker fan-out** across per-domain queues. On the graph side, `AttackGraphService` uses a clean `GraphStoreAdapter` interface—zero-infra PostgreSQL + NetworkX handles up to ~50,000 edges in milliseconds, and swapping to Neo4j only requires enabling the `Neo4jAdapter`.

### Q7. How do you discover Shadow Assets that don't even live under the bank's main domain or aren't in the CMDB?
**Answer:** Our **5-Signal Entity Resolution Engine (`attribution_engine.py`)** correlates five independent passive signals: (1) Domain & DNS/SPF hierarchy, (2) TLS Certificate Legal Organization (`Subject O`), (3) Certificate SAN overlap, (4) Dedicated bank `/24` IP & ASN clustering, and (5) **Shodan-compatible MurmurHash3 (`/favicon.ico`) brand hash matching**. Any attributed asset missing from the bank's `known_inventory` CMDB seed list is automatically flagged `is_shadow = True` with an auditable confidence score and plain-English explanation.

### Q8. What happens if a frontend JavaScript bundle is heavily minified on a single 50,000-character line?
**Answer:** Naive regex-line matchers either dump 50 KB of unreadable text or accidentally mix auth headers from one function into an unrelated URL two functions away. Our `js_ast_hunter.py` uses a **statement-boundary-aware call-context extractor** (tracking balanced parentheses `()` and braces `{}`) to isolate each `fetch()` / `axios` call cleanly and slices a tight `±85`-character excerpt around the matched string literal—preserving exact line numbers, script URLs, auth hints, and leaked non-prod hostnames cleanly.

### Q9. How do you run AegisGraph at ₹0 cost without paid Shodan, Censys, or Commercial Threat Intel licenses?
**Answer:** Every single data source is free and open: `crt.sh` for Certificate Transparency, `dnspython` for public DNS + Team Cymru DNS TXT for ASN, native Python `ssl` + `cryptography` + `mmh3` for TLS & favicon hashing, free public **NVD API 2.0**, **FIRST EPSS**, and **CISA KEV** catalogs with Redis caching, PostgreSQL + NetworkX for the graph engine, and a built-in grounded local Stage 2 CVE verifier (with optional pluggable Gemini/OpenAI keys whenever desired).

### Q10. How can AU Bank's SOC integrate AegisGraph into existing Jira / ServiceNow / SIEM workflows?
**Answer:** Because every finding (`assets`, `apis`, `vulnerabilities`, `third_parties`, `drift_events`, and `risk/prioritized`) is exposed via clean, versioned REST JSON endpoints (`/api/v1/...`) with structured `evidence_json`, `before_json`/`after_json` diffs, and concrete `remediation_steps`, the `DriftEngine` can emit webhook payloads directly into Splunk/Microsoft Sentinel SIEMs or auto-open Jira tickets whenever a `Critical` drift event (like a newly exposed UAT portal, weakened CSP, or 11-day expiring TLS cert) triggers.
