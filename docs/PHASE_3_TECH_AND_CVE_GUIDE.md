# AegisGraph — Phase 3: Technology Fingerprinting, CVE Enrichment & Two-Stage AI Judge Guide

Welcome to **Phase 3 of AegisGraph** for **AU Small Finance Bank** (AUreka Hackathon — Use Case 4).

Phases 1 and 2 mapped *what assets exist, which environment they belong to, and what Shadow APIs they expose*. Phase 3 discovers **what software runs underneath those websites**, links it to real-world vulnerability intelligence, and uses a **Two-Stage AI Applicability Judge** to cut through scanner noise so banking security teams only chase real, exploitable threats.

---

## 1. Plain-English Glossary: CPE, CVE, CVSS, EPSS & CISA KEV

Think of your bank's external websites like **a fleet of armored bank vans** on the road:

| Term | Plain-English Meaning | Armored Van Analogy |
|---|---|---|
| **CPE** *(Common Platform Enumeration)* | A standardized barcode name for a software product and version (e.g., `nginx/1.18.0 (Ubuntu)` becomes `cpe:2.3:a:f5:nginx:1.18.0:*:*:*:*:*:*:*`). | The exact **make, model, and year** stamped on a van's engine (`Brand: F5, Model: Nginx, Year: 1.18.0`). |
| **CVE** *(Common Vulnerabilities and Exposures)* | A unique global ticket ID for a publicly known software security flaw (e.g., `CVE-2023-44487`). | An official **safety recall number** issued for a faulty lock on that van model. |
| **CVSS** *(Common Vulnerability Scoring System)* | A `0.0–10.0` score measuring how severe the flaw would be *in theory* if someone exploited it (`9.8 = CRITICAL`). | How bad the crash would be *if* the faulty lock broke — **not** how likely thieves are to target it today. |
| **EPSS** *(Exploit Prediction Scoring System)* | A free data-science score (`0.0–1.0`, i.e., `0%–100%`) from FIRST.org predicting the **real-world probability** attackers will exploit this CVE in the next 30 days. | The **actual theft rate** for that van lock over the past month (`0.94 = 94% chance thieves are actively using this trick`). |
| **CISA KEV** *(Known Exploited Vulnerabilities)* | A curated catalog published by the US cybersecurity agency (CISA) listing CVEs confirmed to be **actively exploited in the wild right now**. | A **live police bulletin**: *"Thieves are breaking into this exact van model tonight — fix immediately!"* |

---

## 2. Why Naive Scanners Produce 70–80% False Positives (and How Our Two-Stage AI Judge Fixes It)

Traditional vulnerability scanners simply read an HTTP header like `Server: nginx/1.18.0 (Ubuntu)`, look up every CVE ever filed against upstream `nginx 1.18.0`, and dump 100 red "CRITICAL" alerts onto the SOC team. In real banking environments, **70–80% of those alerts are false positives** because of four blind spots:

1. **OS-Vendor Backported Patches (Ubuntu / Debian / RHEL):** Ubuntu 20.04 ships security fixes (such as `USN-4968-1`) directly into its `nginx 1.18.0` package *without changing the `1.18.0` version banner*. A naive scanner sees `1.18.0` and screams "HIGH/CRITICAL" even though Ubuntu patched it years ago.
2. **Operating System Mismatches:** Even a famous `CVSS 9.8` CISA KEV vulnerability like `CVE-2024-4577` (PHP-CGI Argument Injection) **only affects Microsoft Windows**. Flagging it as critical on a Linux/Ubuntu server wastes incident response hours.
3. **Edge WAF & CSP Mitigations:** A DOM XSS bug in `jQuery 3.5.1` (`CVE-2020-11022`) or an HTTP/2 Rapid Reset attack (`CVE-2023-44487`) has dramatically lower immediate risk on `aubank.in` (shielded by **Akamai WAF + strict Content-Security-Policy**) than on an unshielded shadow UAT portal (`uat-cards.aubank.in`) with **no WAF and no CSP**.
4. **Local-Only or Disabled Optional Modules:** Vulnerabilities requiring local shell access (`LOCAL` vector) or unused optional modules (`ngx_http_mp4_module`) cannot be exploited passively over the internet.

### How AegisGraph's Two-Stage AI Judge Eliminates Noise

```mermaid
flowchart TD
    A["Passive HTTP Headers, Cookies, HTML Meta & Script Paths"] --> B["tech_fingerprinter.py\nDetects Stack + Tracks version_changed Drift"]
    B --> C["cpe_normalizer.py\nNormalizes to CPE 2.3 + Extracts Ubuntu/Debian/RHEL Hints"]
    C --> D["threat_feeds.py (Redis/Local Cached)\nNVD API 2.0 + FIRST EPSS + CISA KEV\n(with Offline Fallback in snapshot_replay)"]
    D --> E["Stage 1: Deterministic Filter\n• Drops OS Mismatches (Windows CVE on Linux)\n• Flags OS-Vendor Backports & Local Vectors\n• Collects Active WAF / CSP / TLS Controls"]
    E --> F["Stage 2: AI Contextual Verifier\n(Gemini / OpenAI / ₹0 Grounded Local Fallback)\nStrict JSON Schema — Grounded ONLY in Passive Evidence"]
    F --> G1["Likely Exploitable\n(Urgent Action Required)"]
    F --> G2["Needs Manual Review\n(Confirm Internal Module/Version)"]
    F --> G3["Mitigated by Edge/WAF\n(Verify Origin Lockdown)"]
    F --> G4["Likely False Positive\n(Noise Eliminated!)"]
    G1 --> H["GET /api/v1/vulnerabilities/triage-funnel/{scan_id}\nProves Exact Noise Reduction %"]
    G2 --> H
    G3 --> H
    G4 --> H
```

Every adjudicated vulnerability receives:
- **`ai_verdict`**: `Likely Exploitable`, `Mitigated by Edge/WAF`, `Likely False Positive`, or `Needs Manual Review`.
- **`ai_confidence`**: `0.0–1.0`.
- **`ai_reasoning`**: 2–3 plain-English sentences referencing *only* observed passive facts (zero hallucinated internal assumptions).
- **`mitigating_controls_json`** & **`remediation_steps`**: Concrete, banking-ready next steps.

> **₹0 Cost Guarantee:** If `GEMINI_API_KEY` or `OPENAI_API_KEY` is set in `.env`, Stage 2 automatically calls the configured LLM with a strict JSON schema prompt. If no API key is configured (or in `snapshot_replay` mode), AegisGraph runs its built-in grounded deterministic verifier at **₹0 cost**.

---

## 3. Database Additions & New Phase 3 Endpoints

### New Tables (Migration `0003_phase3_tech_and_cves`)
- **`technologies`**: `id`, `asset_id`, `category` (`Web Server`, `Framework`, `CMS`, `Database`, `OS`, `Language`, `Cloud/CDN`), `product_name`, `raw_version`, `normalized_cpe`, `confidence_score`, `evidence_json`, `previous_version`, `version_changed`.
- **`vulnerabilities`**: `id`, `asset_id`, `technology_id`, `cve_id`, `cvss_score`, `cvss_severity`, `epss_score`, `epss_percentile`, `is_cisa_kev`, `raw_description`, `ai_verdict`, `ai_confidence`, `ai_reasoning`, `mitigating_controls_json`, `evidence_json`, `remediation_steps`.

### New Phase 3 API Routes
- **`GET /api/v1/technologies`** — Filter by `org_id`, `asset_id`, `category`, `product_name`, `version_changed=true`.
- **`GET /api/v1/vulnerabilities`** — Filter by `org_id`, `asset_id`, `ai_verdict`, `is_cisa_kev=true`, `min_epss`, `min_cvss`, `cve_id`.
- **`GET /api/v1/vulnerabilities/triage-funnel/{scan_id}`** — Exact funnel counters (`raw_cves_matched` -> `after_cpe_norm` -> `after_epss_kev` -> `verified_actionable`), `noise_reduction_pct`, and `verdict_breakdown`.

---

## 4. Step-by-Step Commands to Test Phase 3 & Inspect the Triage Funnel

### Step 1: Rebuild & Start Docker (Applies Migration `0003` Automatically)

```powershell
docker compose up --build -d
curl.exe -s http://localhost:8000/health
```

### Step 2: Register AU Bank & Run a Scan (Executes Phases 1, 2 & 3 End-to-End)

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

Start the scan using the returned organization `id` as `<ORG_ID>`:
```powershell
curl.exe -s -X POST http://localhost:8000/api/v1/scans/start `
  -H "Content-Type: application/json" `
  -d '{
    "org_id": "<ORG_ID>",
    "mode": "snapshot_replay",
    "target_domains": ["aubank.in"]
  }'
```

Copy the returned scan `id` as `<SCAN_ID>`.

### Step 3: Inspect the Noise-Reduction Triage Funnel

```powershell
curl.exe -s "http://localhost:8000/api/v1/vulnerabilities/triage-funnel/<SCAN_ID>"
```

Example output showing concrete false-positive reduction:
```json
{
  "scan_id": "<SCAN_ID>",
  "raw_cves_matched": 14,
  "after_cpe_norm": 13,
  "after_epss_kev": 7,
  "verified_actionable": 6,
  "noise_eliminated": 8,
  "noise_reduction_pct": 57.1,
  "verdict_breakdown": {
    "Likely Exploitable": 3,
    "Mitigated by Edge/WAF": 1,
    "Likely False Positive": 7,
    "Needs Manual Review": 3
  }
}
```

### Step 4: Inspect Fingerprinted Technologies & Filtered Vulnerabilities

**All detected technologies and normalized CPE 2.3 strings:**
```powershell
curl.exe -s "http://localhost:8000/api/v1/technologies?org_id=<ORG_ID>"
```

**Only technologies whose version drifted since the last scan:**
```powershell
curl.exe -s "http://localhost:8000/api/v1/technologies?org_id=<ORG_ID>&version_changed=true"
```

**Urgent actionable vulnerabilities (`Likely Exploitable`):**
```powershell
curl.exe -s "http://localhost:8000/api/v1/vulnerabilities?org_id=<ORG_ID>&ai_verdict=Likely%20Exploitable"
```

**CISA KEV actively exploited CVEs with EPSS >= 90%:**
```powershell
curl.exe -s "http://localhost:8000/api/v1/vulnerabilities?org_id=<ORG_ID>&is_cisa_kev=true&min_epss=0.9"
```

**Eliminated false positives (to audit why AegisGraph dismissed Ubuntu backports & Windows-only CVEs):**
```powershell
curl.exe -s "http://localhost:8000/api/v1/vulnerabilities?org_id=<ORG_ID>&ai_verdict=Likely%20False%20Positive"
```

### Step 5: Run the Complete Phase 1–3 Pytest Suite

```powershell
docker compose exec backend pytest -v
```

Or locally from `backend/`:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
