# AegisGraph — Phase 2: Environment Classification & Shadow API Inventory Guide

Welcome to **Phase 2 of AegisGraph** for **AU Small Finance Bank** (AUreka Hackathon — Use Case 4).

Phase 1 taught AegisGraph *what domains, portals, and cloud buckets belong to the bank*. Phase 2 answers two deeper questions automatically on every scan:
1. **Which lifecycle environment is each asset running in** (`Production`, `UAT`, `QA`, `Development`, `Testing`, `Sandbox`, or `Unknown`) — and are any **non-production portals accidentally exposed to the public internet**?
2. **What APIs (REST, GraphQL, SOAP) power the bank's websites** — including undocumented **Shadow APIs** and leaked internal/UAT backend URLs hidden inside public JavaScript files and HTTP security headers?

---

## 1. Environment Classification: How It Works & Why Leaked Non-Prod Portals Are Dangerous

### Why Leaked UAT, QA, and Sandbox Portals Put a Bank at Risk
Banks rigorously harden their **Production** portals (`netbanking.aubank.in`, `api.aubank.in`) with enterprise WAFs (Akamai/CloudFront), strict TLS certificates, MFA, and 24×7 SOC monitoring.

However, **UAT (User Acceptance Testing)**, **QA**, **Development**, **Testing**, and **Sandbox** portals are frequently spun up quickly by project teams or external vendors and often suffer from:
- **No WAF or DDoS shield** (hosted directly on an AWS EC2 instance or staging S3 bucket).
- **Weaker security controls** (debug headers enabled, test OTP bypasses, outdated TLS 1.2 or expiring Let's Encrypt certificates, default or shared test credentials).
- **Real or semi-masked customer data** copied from production for troubleshooting.
- **Unmonitored entry points** that attackers exploit as a stepping stone into the bank's internal network or partner APIs.

### How AegisGraph Classifies Environments (100% Auditable)
Instead of a mysterious "black-box" guess, [`EnvironmentClassifier`](../backend/app/services/classification/env_classifier.py) uses an **explainable weighted-feature logistic (softmax) hybrid model**. Every clue adds an explicit score to one of the six lifecycle classes (`Production`, `UAT`, `QA`, `Development`, `Testing`, `Sandbox`), converts scores into a calibrated `env_confidence` (`0.0–1.0`), and records **every single matched signal** inside `env_evidence_json`:

| Signal Category | Example Clues Inspected Passively | Typical Classification |
|---|---|---|
| **Hostname & URL Tokens** | `uat-`, `preprod`, `staging`, `qa-`, `dev-`, `sandbox`, `beta`, `test` (checked on label boundaries so `device.aubank.in` never false-triggers `dev`) | Matching non-prod environment |
| **TLS Certificate Signals** | Self-signed cert, Let's Encrypt `(STAGING)` CA, non-prod SANs (`cards-staging.aubank.in`), short-lived DV cert vs. 365-day bank OV/EV cert (`AU Small Finance Bank Limited`) | `Development`/`Testing`/`UAT` vs. `Production` |
| **HTTP Headers & `robots.txt`** | `X-Robots-Tag: noindex`, `X-Environment: uat`, `X-Debug-Token`, `robots.txt` with `User-agent: * / Disallow: /` | Non-production indicator |
| **HTML DOM & Banner Text** | Page `<title>` or banner text such as `"UAT Environment — Do Not Use Real Credentials"` or `"Developer Sandbox"` | Matching non-prod environment |

Whenever an asset is classified as **UAT, QA, Development, Testing, or Sandbox** *and* is publicly reachable on the internet, AegisGraph automatically sets **`is_exposed_non_prod = true`** and raises a high-priority alert in `GET /api/v1/environments/summary`.

---

## 2. What Is a "Shadow API" & How Passive JS + CSP Forensics Finds Them

### Plain-English Definition
A **Shadow API** is a live backend endpoint (REST, GraphQL, or SOAP) that a website or mobile/web frontend actively talks to, **but which is missing from the bank's official API documentation** (`/openapi.json`, `/swagger.json`, `/v3/api-docs`). Because nobody documented it, security teams often miss it during API gateway enforcement, authentication reviews, and penetration testing.

### Three Passive Discovery Channels (Zero Fuzzing, Strictly Allowlisted)
1. **Documentation & Spec Detector (`spec_detector.py`):** Passively fetches standard read-only paths (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/graphql`, `/robots.txt`, `/sitemap.xml`) via `GET` within the banking allowlist and rate limits. Endpoints listed in OpenAPI/Swagger are marked `is_documented = true, is_shadow_api = false`.
2. **JavaScript Bundle AST/Token Forensics (`js_ast_hunter.py`):** Reads publicly served `<script src="...">` bundles (strictly capped by bundle count and byte size, and allowlist-validated), tokenizes string/template literals inside each JS call expression without bleeding across minified functions, and extracts REST routes, GraphQL queries, SOAP `.asmx`/`.wsdl` URLs, authentication headers, and **leaked non-prod hostnames**.
3. **Content-Security-Policy Forensics (`csp_inspector.py`):** Reads the browser's `Content-Security-Policy` HTTP header (`connect-src`, `script-src`, `frame-src`). Because websites must explicitly whitelist every API backend their browser JavaScript is allowed to call in `connect-src`, CSP headers frequently reveal undocumented partner gateways and leaked UAT backends without sending a single extra request.

### Concrete Before / After Example (Minified JS Bundle -> Forensic Shadow API Evidence)

**BEFORE — Raw Minified Public JavaScript (`https://aubank.in/static/js/app.a8f31c.min.js`, Line 1):**
```javascript
var n=function(){return fetch('/api/v2/leads/quick-apply',{method:'POST',headers:{'X-API-Key':'au-pub-lead-key'}})};function loadOffers(t){return fetch('https://uat-api.aubank.in/v1/cards/offers',{headers:{Authorization:'Bearer '+t}})};const gql=()=>fetch('https://api.aubank.in/graphql',{method:'POST',body:JSON.stringify({operationName:'GetCardOffers',query:'query GetCardOffers{offers{id}}'})});
```

**AFTER — Structured Shadow API Records Produced Automatically by AegisGraph:**

1. **Leaked Non-Prod REST API (`Internal-Leaked`):**
```json
{
  "endpoint_url": "https://uat-api.aubank.in/v1/cards/offers",
  "protocol": "REST",
  "api_version": "v1",
  "auth_mechanism": "OAuth2/Bearer",
  "is_documented": false,
  "is_shadow_api": true,
  "exposure_level": "Internal-Leaked",
  "discovery_source": "JS_AST_Bundle",
  "confidence_score": 0.9,
  "evidence_json": {
    "script_url": "https://aubank.in/static/js/app.a8f31c.min.js",
    "script_filename": "app.a8f31c.min.js",
    "line_number": 1,
    "code_snippet": "...function loadOffers(t){return fetch('https://uat-api.aubank.in/v1/cards/offers',{headers:{Authorization:'Bearer '+t}})}...",
    "auth_hint": "Authorization: Bearer token header detected ('Authorization:'Bearer')",
    "leaked_non_prod_host": true,
    "leaked_environment": "UAT",
    "summary": "LEAKED UAT API: Production/public JS bundle 'app.a8f31c.min.js' (line 1) hardcodes non-production backend 'https://uat-api.aubank.in/v1/cards/offers'."
  }
}
```

2. **Undocumented Shadow REST API (`API Key` Auth):** `https://aubank.in/api/v2/leads/quick-apply` (`protocol: "REST"`, `api_version: "v2"`, `auth_mechanism: "API Key"`, `is_shadow_api: true`).
3. **Shadow GraphQL API:** `https://api.aubank.in/graphql` (`protocol: "GraphQL"`, `is_shadow_api: true`).

---

## 3. Updated Database Schema & New Phase 2 Files

### Database Additions (Migration `0002_phase2_env_and_apis`)
- **`assets` table (extended):**
  - `environment` (`Production`, `UAT`, `QA`, `Development`, `Testing`, `Sandbox`, `Unknown`)
  - `env_confidence` (`float` `0.0–1.0`)
  - `env_evidence_json` (`JSONB` list of every matched classification signal + risk flag)
  - `is_exposed_non_prod` (`boolean` — `true` if non-prod and publicly reachable)
- **`apis` table (new):**
  - `id`, `org_id`, `asset_id`, `endpoint_url`, `protocol` (`REST`/`GraphQL`/`SOAP`/`Unknown`), `api_version`, `auth_mechanism` (`OAuth2/Bearer`/`API Key`/`Session Cookie`/`Basic`/`None/Unauthenticated`/`Unknown`), `is_documented`, `is_shadow_api`, `exposure_level` (`Public`/`Partner`/`Internal-Leaked`), `discovery_source` (`OpenAPI/Swagger`/`JS_AST_Bundle`/`CSP_Header`/`GraphQL_Schema`/`Robots_Sitemap`), `evidence_json`, `confidence_score`, `first_seen`, `last_seen`.

### New & Updated Phase 2 Files
- `backend/alembic/versions/0002_phase2_env_and_apis.py` — Incremental PostgreSQL migration.
- `backend/app/models/api_inventory.py` — `APIInventory` SQLAlchemy ORM model + enums.
- `backend/app/services/classification/env_classifier.py` — Weighted-feature softmax `EnvironmentClassifier`.
- `backend/app/services/api_inventory/spec_detector.py` — Passive OpenAPI/Swagger, GraphQL, `robots.txt`, and `sitemap.xml` parser.
- `backend/app/services/api_inventory/js_ast_hunter.py` — Bounded allowlisted `<script src>` fetcher + call-site-aware JS bundle forensics engine.
- `backend/app/services/api_inventory/csp_inspector.py` — `Content-Security-Policy` (`connect-src`, `script-src`, `frame-src`) extractor.
- `backend/app/services/api_inventory/correlator.py` — Deduplicates APIs and reconciles OpenAPI specs vs. Shadow APIs.
- `backend/app/api/v1/apis.py` — `GET /api/v1/apis` and `GET /api/v1/apis/{api_id}`.
- `backend/app/api/v1/environments.py` — `GET /api/v1/environments/summary`.

---

## 4. Exact Step-by-Step Commands to Test Phase 2

### Step 1: Rebuild & Start Docker Stack (Applies Migration `0002` Automatically)

```powershell
docker compose up --build -d
```

Verify health shows Phase 2 active:
```powershell
curl.exe -s http://localhost:8000/health
```

### Step 2: Register AU Bank & Trigger a Scan (Phase 1 + Phase 2 Run Together)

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

Start the scan using the returned `id` as `<ORG_ID>`:
```powershell
curl.exe -s -X POST http://localhost:8000/api/v1/scans/start `
  -H "Content-Type: application/json" `
  -d '{
    "org_id": "<ORG_ID>",
    "mode": "snapshot_replay",
    "target_domains": ["aubank.in"]
  }'
```

The scan `summary_json` now reports both Phase 1 and Phase 2 metrics (`environment_counts`, `exposed_non_prod_count`, `total_apis_discovered`, `shadow_apis_detected`, `documented_apis_count`, and `leaked_non_prod_apis_count`).

### Step 3: Query the Environment Classification Summary & Exposed Non-Prod Alerts

```powershell
curl.exe -s "http://localhost:8000/api/v1/environments/summary?org_id=<ORG_ID>"
```

Expected highlights:
- `counts_by_environment`: breakdown across `Production`, `UAT`, `QA`, `Development`, `Testing`, `Sandbox`, `Unknown`.
- `exposed_non_prod_alerts`: flags `uat-cards.aubank.in` and `au-statements-staging.aubank.in` with their exact `env_evidence_json` reasons and WAF status.

### Step 4: Query & Filter the Shadow API Inventory

**All undocumented Shadow APIs:**
```powershell
curl.exe -s "http://localhost:8000/api/v1/apis?org_id=<ORG_ID>&is_shadow_api=true"
```

**Leaked non-production / internal APIs found in production JS bundles & CSP headers:**
```powershell
curl.exe -s "http://localhost:8000/api/v1/apis?org_id=<ORG_ID>&exposure_level=Internal-Leaked"
```

**Filter by protocol (`GraphQL`, `SOAP`, `REST`) or authentication mechanism (`OAuth2/Bearer`, `API Key`, `Session Cookie`):**
```powershell
curl.exe -s "http://localhost:8000/api/v1/apis?org_id=<ORG_ID>&protocol=GraphQL"
curl.exe -s "http://localhost:8000/api/v1/apis?org_id=<ORG_ID>&protocol=SOAP"
curl.exe -s "http://localhost:8000/api/v1/apis?org_id=<ORG_ID>&auth_mechanism=OAuth2/Bearer"
```

### Step 5: Run the Automated Phase 1 + Phase 2 Pytest Suite

Inside Docker:
```powershell
docker compose exec backend pytest -v
```

Or locally from `backend/`:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
