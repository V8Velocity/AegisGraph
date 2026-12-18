# AegisGraph — Phase 1: Passive External Asset Discovery & Shadow Asset Attribution Guide

Welcome to **Phase 1 of AegisGraph**, the AI-Powered External Attack Surface Management (EASM) and Third-Party Supply Chain Intelligence Platform built for **AU Small Finance Bank** (AUreka Hackathon — Use Case 4).

This guide is written in plain English so anyone on a security, engineering, or audit team can understand **what Phase 1 does, how every file works, and how to run it locally in minutes at ₹0 cost**.

---

## 1. Plain-English Glossary of Technical Terms

Before diving into the architecture, here are the key security terms used throughout Phase 1:

- **External Attack Surface Management (EASM):** Continuously finding and tracking everything your bank exposes to the public internet (websites, APIs, login portals, subdomains, cloud storage buckets) from an outsider's perspective.
- **Shadow Asset:** A real, internet-facing website, subdomain, test portal, or cloud bucket that belongs to your bank, **but is missing from your official IT inventory (CMDB)**. Example: `uat-cards.aubank.in` launched by a dev team for testing and forgotten on the public internet without a WAF.
- **CMDB (Configuration Management Database):** The bank's official spreadsheet or database of approved, known servers and domains (for example: `aubank.in`, `netbanking.aubank.in`, `api.aubank.in`).
- **Certificate Transparency (CT) Logs (`crt.sh`):** A public, tamper-proof global ledger where Certificate Authorities must publish every HTTPS/SSL certificate they issue. Checking `crt.sh` lets us discover subdomains like `uat-cards.aubank.in` **without ever sending a single packet to the bank's servers**.
- **SAN (Subject Alternative Name):** A field inside an HTTPS certificate that lists all the extra domain names covered by that same certificate. Example: a certificate for `legacy-partner-portal.aubank.in` that also lists `aubank.in` in its SAN field proves both belong to the same organization.
- **Passive DNS:** Reading public internet address book records (`A`, `AAAA`, `CNAME`, `NS`, `MX`, `TXT`) to see which IP address, cloud provider (AWS/Azure/GCP), or CDN/WAF (Akamai/Cloudflare) hosts a domain, as well as email security policies like **SPF** and **DMARC**.
- **ASN (Autonomous System Number):** A unique global ID number assigned to a network operator or cloud provider. Example: `AS13335` is Cloudflare, `AS16509` is Amazon AWS, and a bank data center has its own ASN. Two domains sharing the bank's dedicated IP block or ASN strongly suggest shared ownership.
- **MurmurHash3 (`mmh3`) Favicon Hash:** Every website usually serves a tiny browser tab icon at `/favicon.ico`. MurmurHash3 turns that icon's raw image bytes into a single short fingerprint number (such as `-1492837461`). If a forgotten marketing microsite (`offers-promo.aubank.in`) serves the exact same AU Bank favicon hash as `aubank.in`, we have strong visual proof it belongs to the bank.
- **WAF / CDN (Web Application Firewall / Content Delivery Network):** A protective shield in front of a website (like Akamai or Cloudflare) that blocks attacks and speeds up traffic. Spotting a Shadow Asset that has **no WAF** helps security teams prioritize urgent fixes.

---

## 2. What Was Built in Phase 1 & UC4 Requirements Satisfied

Phase 1 lays the secure, production-ready foundation for AegisGraph and completes **Task 1 (Passive External Asset Discovery & Shadow Asset Attribution)**:

| UC4 Requirement | How Phase 1 Satisfies It |
|---|---|
| **Zero-cost, safe banking EASM foundation** | Monorepo with FastAPI (async), PostgreSQL 16, Redis 7, and Docker Compose running with **₹0 paid API keys**. |
| **Strict authorization & non-intrusive scanning** | Hard-enforced `TargetAllowlist` guardrail checking BOTH the database `allowed_scope` and global `ALLOWED_TARGETS` env config, SSRF/private-IP blocking, per-domain token-bucket rate limiting, polite `User-Agent`, and zero port scanning or active exploitation. |
| **Reliable hackathon demo & live OSINT modes** | Every scan supports `mode="live_passive"` (real passive CT/DNS/HTTP/TLS lookups) and `mode="snapshot_replay"` (deterministic offline fixture replay for guaranteed demos). |
| **Multi-signal Entity Resolution & Shadow Asset detection** | `AttributionEngine` scores 5 independent signals (Domain Ownership, TLS Org, SAN Overlap, ASN/IP Cluster, Favicon MurmurHash3) into a `0.0–1.0` confidence score and flags uninventoried assets as `is_shadow = True`. |
| **Explainable Audit Provenance** | Every discovered asset stores structured `evidence_json` explaining *why* it was attributed, which signals matched, and why it was marked Known vs. Shadow. |
| **Future-ready for Phase 4 Continuous Drift** | Every scan writes immutable point-in-time records into `asset_snapshots` so Phase 4 can diff certificate expiry, IP changes, and newly exposed portals over time. |

---

## 3. Data-Flow Diagram (Allowlist to Attributed Asset with Evidence)

The diagram below traces how a domain enters AegisGraph, clears the mandatory banking guardrails, gets enriched passively, and becomes an attributed asset with full audit evidence:

```mermaid
flowchart TD
    A["POST /api/v1/scans/start (org_id, target_domains, mode)"] --> B["TargetAllowlist Guardrail\n(DB allowed_scope + Env ALLOWED_TARGETS + SSRF Check)"]
    B -- "Unauthorized or Private IP" --> X["HTTP 403 Forbidden\nTARGET_NOT_ALLOWED (Zero outbound traffic)"]
    B -- "Authorized Target" --> C{"Scan Mode?"}

    C -- "live_passive" --> D1["CTCollector (crt.sh)\nSubdomains, SANs, Historical Certs"]
    D1 --> D2["DNSCollector (dnspython)\nA, AAAA, CNAME, NS, MX, TXT, SPF/DMARC, Cloud/CDN/ASN"]
    D2 --> D3["HTTPTLSCollector (Ports 443/80, GET/HEAD only)\nX.509 Cert, WAF Headers, MurmurHash3 Favicon"]

    C -- "snapshot_replay" --> E["Offline Snapshot Replay Loader\n(aubank_snapshot.json — Allowlist Verified)"]

    D3 --> F["AttributionEngine (5-Signal Entity Resolution)\n1. Domain Ownership  2. TLS Org  3. SAN Overlap\n4. ASN/IP Cluster    5. Favicon MurmurHash3"]
    E --> F

    F --> G{"Present in CMDB\nknown_inventory?"}
    G -- "Yes" --> H1["is_shadow = false\n(Known Inventory Asset)"]
    G -- "No & confidence >= 0.35" --> H2["is_shadow = true\n(SHADOW ASSET Flagged)"]

    H1 --> I["Persist to PostgreSQL:\nUpsert assets + Insert asset_snapshots + evidence_json"]
    H2 --> I
    I --> J["GET /api/v1/assets?is_shadow=true&min_confidence=0.5\nReturns Attributed Assets + Full Audit Evidence"]
```

---

## 4. Folder & File-by-File Map

```text
AegisGraph/
├── docker-compose.yml                  # Runs PostgreSQL 16, Redis 7, and FastAPI backend in one command
├── .env.example                        # Safe ₹0-cost configuration defaults & ALLOWED_TARGETS guardrail
├── .gitignore                          # Git exclusions for Python, .env, caches, and Phase 5 frontend
├── README.md                           # Monorepo overview
├── frontend/                           # Placeholder folder for Phase 5 (Next.js 15 + Tailwind CSS)
├── docs/
│   └── PHASE_1_DISCOVERY_GUIDE.md      # This human-readable Phase 1 guide
└── backend/
    ├── Dockerfile                      # Python 3.11 container running Alembic migrations + Uvicorn
    ├── requirements.txt                # Pinned Python dependencies (FastAPI, SQLAlchemy 2.0, dnspython, mmh3, etc.)
    ├── pyproject.toml                  # Pytest async configuration
    ├── alembic.ini                     # Alembic migration runner configuration
    ├── alembic/
    │   ├── env.py                      # Async SQLAlchemy migration bootstrap
    │   └── versions/
    │       └── 0001_initial_phase1_schema.py  # Creates organizations, scans, assets, asset_snapshots tables
    ├── app/
    │   ├── main.py                     # FastAPI application entrypoint, CORS, and /health endpoint
    │   ├── core/
    │   │   ├── config.py               # Pydantic v2 Settings loader reading .env with safe defaults
    │   │   └── guardrails.py           # TargetAllowlist, SSRF blocker, DomainRateLimiter, and PassiveGuardrail
    │   ├── db/
    │   │   ├── base.py                 # SQLAlchemy 2.0 DeclarativeBase
    │   │   └── session.py              # Async database engine & FastAPI get_db() session dependency
    │   ├── models/
    │   │   ├── organization.py         # Organization table (scope, primary domains, CMDB known_inventory)
    │   │   ├── scan.py                 # Scan execution audit table (mode, status, summary_json)
    │   │   ├── asset.py                # Attributed external assets table (confidence, shadow flag, evidence_json)
    │   │   └── asset_snapshot.py       # Immutable per-scan asset state table for Phase 4 drift diffing
    │   ├── schemas/
    │   │   ├── organization.py         # Pydantic v2 input/output models for /organizations
    │   │   ├── scan.py                 # Pydantic v2 input/output models for /scans
    │   │   └── asset.py                # Pydantic v2 output models for /assets
    │   ├── services/
    │   │   └── discovery/
    │   │       ├── types.py            # Shared typed dataclasses passed between collectors & scorer
    │   │       ├── ct_collector.py     # Passive crt.sh Certificate Transparency subdomain & SAN collector
    │   │       ├── dns_collector.py    # Passive dnspython resolver + Cloud/CDN/WAF/SPF/DMARC/ASN inference
    │   │       ├── http_tls_collector.py # Non-intrusive HEAD/GET headers, X.509 cert parser & mmh3 favicon hasher
    │   │       ├── attribution_engine.py # 5-signal Entity Resolution scorer, Shadow Asset flagger & evidence builder
    │   │       ├── snapshot_replay.py  # Deterministic offline fixture replay loader for reliable demos
    │   │       ├── orchestrator.py     # End-to-end scan pipeline wiring guardrails, collectors, attribution & DB
    │   │       └── fixtures/
    │   │           └── aubank_snapshot.json  # Realistic synthetic AU Small Finance Bank passive OSINT dataset
    │   └── api/
    │       └── v1/
    │           ├── router.py           # Mounts all v1 endpoints under /api/v1
    │           ├── organizations.py    # POST/GET /api/v1/organizations
    │           ├── scans.py            # POST /api/v1/scans/start & GET /api/v1/scans/{scan_id}
    │           └── assets.py           # GET /api/v1/assets & GET /api/v1/assets/{asset_id}
    └── tests/
        ├── conftest.py                 # Async in-memory SQLite DB & FastAPI ASGI test client fixtures
        ├── test_guardrails.py          # Unit tests for allowlist blocking, SSRF protection, rate limiting
        ├── test_collectors_and_attribution.py  # Unit tests for CT, DNS, TLS/mmh3, attribution & shadow detection
        └── test_api_integration.py     # End-to-end API tests covering 403 rejection, scan replay, and filtering
```

---

## 5. Step-by-Step Guide: Run Docker, Trigger a Scan & Verify the API

### Step 1: Create your `.env` file

From the repository root (`AegisGraph/`):

**PowerShell (Windows):**
```powershell
Copy-Item .env.example .env
```

**macOS / Linux:**
```bash
cp .env.example .env
```

### Step 2: Start PostgreSQL 16, Redis 7, and the FastAPI Backend

```powershell
docker compose up --build -d
```

Wait ~10 seconds for PostgreSQL health checks and Alembic migrations (`alembic upgrade head`) to finish automatically, then verify the service is healthy:

```powershell
curl.exe -s http://localhost:8000/health
```

Expected response:
```json
{
  "status": "ok",
  "service": "AegisGraph",
  "phase": "1-passive-discovery",
  "default_scan_mode": "snapshot_replay"
}
```

You can also open the interactive Swagger UI in your browser at: **http://localhost:8000/docs**

---

### Step 3: Register AU Small Finance Bank (Scope + Known CMDB Inventory)

Register the target organization with its authorized `allowed_scope` and a seed `known_inventory` of 3 official CMDB domains (`aubank.in`, `netbanking.aubank.in`, `api.aubank.in`):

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

Copy the returned `"id"` (for example `ORG_ID="<paste-uuid-here>"`).

---

### Step 4: Verify the Mandatory Banking Guardrail Blocks Unauthorized Targets

Try scanning an unauthorized lookalike domain (`evil-aubank.in`):

```powershell
curl.exe -i -X POST http://localhost:8000/api/v1/scans/start `
  -H "Content-Type: application/json" `
  -d '{
    "org_id": "<YOUR_ORG_ID>",
    "mode": "snapshot_replay",
    "target_domains": ["evil-aubank.in"]
  }'
```

Expected result: **HTTP `403 Forbidden`** with zero outbound requests made:
```json
{
  "detail": {
    "error": "TARGET_NOT_ALLOWED",
    "target": "evil-aubank.in",
    "reason": "Target 'evil-aubank.in' is outside the organization's authorized allowed_scope.",
    "allowed_scope": ["aubank.in", "*.aubank.in"]
  }
}
```

---

### Step 5: Trigger an Authorized Passive Discovery Scan

Run a deterministic offline scan (`mode="snapshot_replay"` — ideal for instant demos; switch to `"live_passive"` to query real `crt.sh`, DNS, and HTTPS/TLS):

```powershell
curl.exe -s -X POST http://localhost:8000/api/v1/scans/start `
  -H "Content-Type: application/json" `
  -d '{
    "org_id": "<YOUR_ORG_ID>",
    "mode": "snapshot_replay",
    "target_domains": ["aubank.in"]
  }'
```

Expected summary inside `"summary_json"`:
- `total_assets_discovered`: `7`
- `known_assets_verified`: `3` (`aubank.in`, `netbanking.aubank.in`, `api.aubank.in`)
- `shadow_assets_detected`: `4` (`uat-cards.aubank.in`, `legacy-partner-portal.aubank.in`, `au-statements-staging.aubank.in`, `offers-promo.aubank.in`)
- `snapshots_recorded`: `7`

Check the scan record at any time:
```powershell
curl.exe -s http://localhost:8000/api/v1/scans/<YOUR_SCAN_ID>
```

---

### Step 6: Inspect Discovered Shadow Assets & Audit Evidence

Fetch only uninventoried **Shadow Assets** with at least `50%` attribution confidence:

```powershell
curl.exe -s "http://localhost:8000/api/v1/assets?org_id=<YOUR_ORG_ID>&is_shadow=true&min_confidence=0.5"
```

Each returned asset includes:
- `asset_type` (`portal`, `bucket`, `domain`, `subdomain`, `ip`)
- `is_shadow`: `true`
- `attribution_confidence`: e.g., `0.95`
- `tls_metadata_json`: certificate issuer, subject org, SANs, `days_to_expiry`, TLS version
- `favicon_hash`: MurmurHash3 fingerprint (`"-1492837461"`)
- `evidence_json`: plain-English `summary`, every matched signal with weights, and the exact CMDB shadow assessment reason.

---

### Step 7: Run the Automated Pytest Verification Suite

Inside the running backend container:
```powershell
docker compose exec backend pytest -v
```

Or locally from `backend/` using a Python 3.11+ virtual environment:
```powershell
cd backend
pytest -v
```

To stop and clean up Docker containers when finished:
```powershell
docker compose down
```
