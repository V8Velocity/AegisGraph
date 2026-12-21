# Phase 7 — Lawful Threat Intelligence, Leak Leads & Vendor/OSS Advisory Engine

> **Workstreams Covered:** AU Small Finance Bank Roadmap **Workstreams D, E, and F** — Software/OSS Dependency & License Intelligence, Lawful Dark-Web/Leak Lead Monitoring, Passive IOC Reputation, and Vendor Security Advisories.

---

## 1. Plain-English Overview: Staying 100% Lawful & Safe in Banking

When a bank monitors external threats beyond its own firewalls, **how** intelligence is collected matters just as much as **what** is found. Phase 7 adds four defensive intelligence capabilities while strictly respecting banking legal, privacy, and compliance boundaries:

| Capability | What It Means in Plain English | What AegisGraph Strictly Refuses To Do |
| :--- | :--- | :--- |
| **Lawful Leak-Mention & Public Code Monitoring** | Checks lawful breach-notification metadata indexes and public code snippets (such as accidentally public GitHub Gists) for masked references to bank domains or test endpoints (e.g., `ops-***@demo-bank.sandbox.local`, `sk_test_****92a1`). | **Never** scrapes criminal dark-web forums, **never** buys or accesses stolen data, and **never** stores raw passwords, OTPs, API secrets, or unmasked PII. |
| **Passive IOC Reputation Correlation** | Cross-checks discovered external IPs (especially direct-origin non-prod hosts without a WAF) and outbound script domains against lawful passive reputation feeds (e.g., AbuseIPDB / OTX passive snapshots). | **Never** runs active intrusion probes or contacts unauthorized IPs. |
| **Vendor & Ransomware Advisories** | Matches the bank's discovered 3rd-party and 4th-party vendors (e.g., chat widgets, CDNs) against lawful public CERT-In/CISA/vendor security bulletins so the SOC immediately knows which bank portals are exposed if a vendor is targeted. | **Never** claims a vendor breach is confirmed without analyst verification. |
| **OSS Dependency & License Governance** | Passively detects open-source packages (like `jquery@3.4.1`, `lodash@4.17.15`, `moment@2.24.0`, or copyleft `GPL-3.0` / `Unknown`-license client bundles) to flag outdated libraries, malicious-package advisories, and enterprise license risks. | **Never** executes untrusted third-party scripts or modifies target applications. |

### Mandatory Banking Governance Guardrails Built Into Code
1. **Automatic Redaction (`redact_sensitive_excerpt`)** — Every excerpt stored in `threat_intel_leads.safe_excerpt` passes through a deterministic redaction filter in [intel_correlator.py](file:///d:/HT/AegisGraph/backend/app/services/threat_intel/intel_correlator.py) that masks email prefixes (`ops***@domain`), API tokens (`sk_test_****92a1`), Bearer tokens, and password assignments (`password=[REDACTED]`).
2. **Uncorroborated-by-Default Rule** — Every newly ingested dark-web, leak, code-exposure, IOC, or advisory hit defaults strictly to `verification_status = "UNCORROBORATED_LEAD"` with mandatory `source_name`, `source_reliability` (`High` / `Medium` / `Low`), `observed_at`, `confidence_score`, and redacted `safe_excerpt`.
3. **Human-in-the-Loop B-RISC Integration** — Uncorroborated or dismissed leads **never** inflate risk scores. Only when a SOC analyst clicks **Confirm Lead** (`ANALYST_CONFIRMED`) does [brisc_scorer.py](file:///d:/HT/AegisGraph/backend/app/services/risk/brisc_scorer.py) elevate exploitability on linked assets/vendors and surface the confirmed threat-intel item in the B-RISC prioritized queue with a transparent explanation.

---

## 2. Database Schema Additions (Alembic Migration `0005`)

Migration file: [0005_phase7_threat_intel_and_oss.py](file:///d:/HT/AegisGraph/backend/alembic/versions/0005_phase7_threat_intel_and_oss.py)

### Table 1: `threat_intel_leads` ([threat_intel.py](file:///d:/HT/AegisGraph/backend/app/models/threat_intel.py))
| Column | Type | Purpose |
| :--- | :--- | :--- |
| `id`, `org_id` | UUID String (PK / FK) | Scoped strictly to an authorized organization |
| `asset_id`, `vendor_id` | Nullable UUID FK | Direct link to an impacted bank `assets` row or `third_parties` vendor |
| `category` | Enum String | `IOC_REPUTATION`, `LAWFUL_LEAK_MENTION`, `PUBLIC_CODE_EXPOSURE`, `RANSOMWARE_ADVISORY`, `VENDOR_ADVISORY`, `OSS_SUPPLY_RISK` |
| `indicator_value` | String(512) | IP, domain, public gist path, `package@version`, masked handle, or advisory ID |
| `title`, `severity` | String | Plain-English summary + `CRITICAL` / `HIGH` / `MEDIUM` / `LOW` |
| `verification_status` | Enum String | Defaults strictly to `UNCORROBORATED_LEAD`; transitions to `ANALYST_CONFIRMED` or `DISMISSED` |
| `source_name`, `source_reliability` | String | Lawful feed provenance and `High` / `Medium` / `Low` reliability rating |
| `observed_at`, `confidence_score` | Timestamp, Float | Freshness timestamp and 0.0–1.0 signal confidence |
| `safe_excerpt` | Text | Strictly masked/redacted proof excerpt (zero raw secrets) |
| `evidence_json`, `recommended_action` | JSONB, Text | Full structured audit evidence & defensive remediation guidance |
| `analyst_rationale`, `reviewed_at` | Text, Timestamp | Audit trail when an analyst confirms or dismisses the lead |

### Table 2: `oss_components` ([oss_component.py](file:///d:/HT/AegisGraph/backend/app/models/oss_component.py))
| Column | Type | Purpose |
| :--- | :--- | :--- |
| `id`, `org_id`, `asset_id` | UUID String | Scoped to organization and specific discovered bank asset |
| `package_name`, `version`, `ecosystem` | String | Package identity + ecosystem (`npm`, `cdn-js`, `python`, `server-lib`) |
| `license_type`, `license_risk` | String | SPDX license (e.g., `MIT`, `BSD-2-Clause`, `GPL-3.0`, `Unknown`) + `Low` / `Medium` / `High` banking risk |
| `is_outdated`, `is_malicious_flagged` | Boolean | Version freshness vs. safe baseline and malicious-package advisory flag |
| `linked_cves_json`, `evidence_json` | JSONB | Correlated CVE/GHSA identifiers and passive detection artifacts |

---

## 3. Architecture & Data Flow

```mermaid
flowchart LR
    A["Passive Discovery & Supply Chain<br/>(Assets, IPs, Tech, Scripts, Vendors)"] --> B["ThreatIntelCorrelator<br/>(Workstreams D · E · F)"]
    B --> C["redact_sensitive_excerpt()<br/>Mask emails, tokens, passwords"]
    C --> D["PostgreSQL: threat_intel_leads<br/>Default: UNCORROBORATED_LEAD"]
    B --> E["PostgreSQL: oss_components<br/>Versions, Licenses, Malicious Flags"]
    D --> F["/threat-intel UI<br/>SOC Analyst Review"]
    F -->|"Confirm Lead (PATCH)"| G["ANALYST_CONFIRMED<br/>Transparent B-RISC Elevation"]
    F -->|"Dismiss (PATCH)"| H["DISMISSED<br/>Archived, Zero Score Inflation"]
    E --> I["/supply-chain UI<br/>OSS & License Dependencies Tab"]
```

---

## 4. New API Endpoints

Implemented in [backend/app/api/v1/threat_intel.py](file:///d:/HT/AegisGraph/backend/app/api/v1/threat_intel.py):

- **`GET /api/v1/threat-intel`**
  - Filters: `org_id`, `category`, `verification_status`, `severity`, `search`, `limit`.
  - Returns total, `uncorroborated_count`, `confirmed_count`, `dismissed_count`, category/severity counters, and enriched lead records with resolved `asset_hostname` and `vendor_name`.
- **`PATCH /api/v1/threat-intel/{lead_id}/status`**
  - Body: `{ "verification_status": "ANALYST_CONFIRMED" | "DISMISSED" | "UNCORROBORATED_LEAD", "rationale": "..." }`
  - Records `reviewed_at` + optional rationale and updates B-RISC immediately for confirmed leads.
- **`GET /api/v1/oss-components`**
  - Filters: `org_id`, `license_risk`, `is_outdated`, `is_malicious_flagged`, `ecosystem`, `search`, `limit`.
  - Returns total, `outdated_count`, `high_license_risk_count`, `malicious_flagged_count`, and enriched OSS records with `asset_hostname` and `asset_environment`.

---

## 5. Frontend Views Added

1. **`/threat-intel`** ([frontend/src/app/threat-intel/page.tsx](file:///d:/HT/AegisGraph/frontend/src/app/threat-intel/page.tsx)):
   - Linked directly from the top navigation bar (`Threat Intel`).
   - Top deep-cobalt governance banner: `LAWFUL SOURCES ONLY · LEADS TREATED AS UNCORROBORATED UNTIL ANALYST REVIEW · CREDENTIALS REDACTED`.
   - 5 category tabs: **All Leads**, **Dark-Web & Leaks**, **IOC Reputation**, **Vendor Advisories**, and **OSS & License Risks**, plus Status/Severity dropdowns and text search.
   - One-click **Confirm Lead** / **Dismiss** / **Reset** analyst workflow buttons + reusable 10-section **Evidence** slide-over drawer.
2. **`/supply-chain` Sub-Tab** ([frontend/src/app/supply-chain/page.tsx](file:///d:/HT/AegisGraph/frontend/src/app/supply-chain/page.tsx)):
   - Clean tab switcher toggling between **`Vendors (16)`** and **`OSS & License Dependencies`** with License Risk filters (`High` / `Medium` / `Low`), `Outdated Only`, `Malicious Flagged`, and Evidence Drawer inspection.

---

## 6. Step-by-Step Demo Verification

### A. Start / Rebuild Full Stack (Auto-Runs Alembic Migration `0005`)
```powershell
docker compose up -d --build
```

### B. Seed Strictly Fictionalized Banking Sandbox (Idempotent Reset)
Click **`Load Banking Demo`** on `http://localhost:3000`, or run via PowerShell:
```powershell
Invoke-RestMethod -Method Post -Uri "http://localhost:8000/api/v1/demo/bootstrap-sandbox" -ContentType "application/json" -Body "{}"
```

### C. Verify Lawful Threat Intel & Analyst Confirmation Flow
1. Open **`http://localhost:3000/threat-intel`**.
2. Confirm the top governance banner is visible and all 6 seeded fictional leads start with **`UNCORROBORATED LEAD`**:
   - **Public Code Exposure:** Gist referencing `uat-cards.demo-bank.sandbox.local` with masked token `sk_test_****92a1`.
   - **Ransomware Advisory:** Upstream widget CDN advisory linked to `Freshworks Freshchat` and impacted bank portals.
   - **IOC Reputation:** Direct-origin UAT IP (`13.126.88.74`) passive reputation alert.
   - **Lawful Leak Lead:** Masked email handle `ops-***@demo-bank.sandbox.local` (zero raw passwords).
   - **Vendor Advisory:** 4th-party outbound script host advisory (`edge-cdn.analytics-vendor.net`).
   - **OSS Supply Risk:** Malicious-flagged / unknown-license client package (`promo-carousel-analytics-sdk@0.9.2`).
3. Click **`Evidence`** on the Public Code Exposure lead -> inspect the redacted safe excerpt and human review status.
4. Click **`Confirm Lead`** -> observe the badge switch to **`CONFIRMED`** and navigate to `/` (`Overview`) to confirm B-RISC transparently incorporates the confirmed threat-intel finding!
5. Open **`http://localhost:3000/supply-chain`** -> switch to **`OSS & License Dependencies`** -> inspect `jquery@3.4.1`, `lodash@4.17.15`, `bank-pdf-statement-viewer@2.1.0` (`GPL-3.0` High Risk), and `promo-carousel-analytics-sdk@0.9.2` (`Unknown` license + Malicious Advisory).

### D. Run Automated Tests
```powershell
# Backend unit + Phase 7 integration suite
Set-Location backend
.\.venv\Scripts\python.exe -m pytest -v

# End-to-end verification
Set-Location ..
backend\.venv\Scripts\python.exe scripts\verify_e2e.py --base-url http://localhost:8000
```
