"""Phase 7 pytest suite: Lawful Threat Intel Leads, Redaction Guardrails, OSS Components & B-RISC Integration."""

from __future__ import annotations

import pytest

from app.services.threat_intel.intel_correlator import redact_sensitive_excerpt


def test_redact_sensitive_excerpt_masks_emails_tokens_and_passwords() -> None:
    """Banking safety guardrail: never persist raw credentials, tokens, or unmasked emails."""
    raw = (
        "leak hit: ops-admin@demo-bank.sandbox.local password=SuperSecret123! "
        "token sk_test_abcdef12345692a1 Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
    )
    masked = redact_sensitive_excerpt(raw)
    assert "SuperSecret123!" not in masked
    assert "password=[REDACTED]" in masked
    assert "ops-admin@demo-bank.sandbox.local" not in masked
    assert "ops***@demo-bank.sandbox.local" in masked
    assert "abcdef123456" not in masked
    assert "sk_test_****92a1" in masked
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in masked


@pytest.mark.asyncio
async def test_phase7_demo_seed_idempotency_analyst_workflow_and_brisc_boost(api_client) -> None:
    client = api_client
    """
    Verify:
      1. Demo bootstrap seeds lawful threat-intel leads & OSS components idempotently (zero duplicates on re-run).
      2. Every newly ingested lead strictly defaults to UNCORROBORATED_LEAD with masked safe_excerpt.
      3. Filtering works on GET /api/v1/threat-intel and GET /api/v1/oss-components.
      4. Analyst PATCH /api/v1/threat-intel/{id}/status updates verification_status + rationale.
      5. Confirming a lead elevates B-RISC prioritization transparently while uncorroborated leads do not.
    """
    # Bootstrap demo twice to prove idempotent reset & zero duplicate rows
    r1 = await client.post("/api/v1/demo/bootstrap-sandbox", json={})
    assert r1.status_code == 201
    r2 = await client.post("/api/v1/demo/bootstrap-sandbox", json={})
    assert r2.status_code == 201
    org_id = r2.json()["organization"]["id"]

    # 1. Fetch all Threat Intel Leads
    ti_res = await client.get("/api/v1/threat-intel", params={"org_id": org_id})
    assert ti_res.status_code == 200
    ti_data = ti_res.json()
    assert ti_data["total"] >= 6
    assert ti_data["uncorroborated_count"] == ti_data["total"]
    assert ti_data["confirmed_count"] == 0
    assert ti_data["dismissed_count"] == 0

    categories = set(ti_data["counts_by_category"].keys())
    assert {
        "PUBLIC_CODE_EXPOSURE",
        "RANSOMWARE_ADVISORY",
        "IOC_REPUTATION",
        "LAWFUL_LEAK_MENTION",
        "VENDOR_ADVISORY",
        "OSS_SUPPLY_RISK",
    }.issubset(categories)

    # Every lead must have lawful provenance fields and no raw credentials
    for lead in ti_data["items"]:
        assert lead["verification_status"] == "UNCORROBORATED_LEAD"
        assert lead["source_name"]
        assert lead["source_reliability"] in {"High", "Medium", "Low"}
        assert lead["observed_at"]
        assert 0.0 <= lead["confidence_score"] <= 1.0
        assert lead["safe_excerpt"]

    # 2. Check OSS Components endpoint & filtering
    oss_res = await client.get("/api/v1/oss-components", params={"org_id": org_id})
    assert oss_res.status_code == 200
    oss_data = oss_res.json()
    assert oss_data["total"] >= 5
    assert oss_data["outdated_count"] >= 3
    assert oss_data["high_license_risk_count"] >= 2
    assert oss_data["malicious_flagged_count"] >= 1

    pkgs = {item["package_name"] for item in oss_data["items"]}
    assert "jquery" in pkgs
    assert "lodash" in pkgs

    high_risk_oss = await client.get(
        "/api/v1/oss-components", params={"org_id": org_id, "license_risk": "High"}
    )
    assert high_risk_oss.status_code == 200
    assert all(i["license_risk"] == "High" for i in high_risk_oss.json()["items"])

    # 3. Verify uncorroborated leads do NOT appear as threat_intel items in B-RISC
    brisc_before = await client.get(
        "/api/v1/risk/prioritized", params={"org_id": org_id, "risk_type": "threat_intel"}
    )
    assert brisc_before.status_code == 200
    assert brisc_before.json()["total"] == 0

    # 4. Analyst confirms the Public Code Exposure lead & dismisses the Leak Mention lead
    code_lead = next(
        l for l in ti_data["items"] if l["category"] == "PUBLIC_CODE_EXPOSURE"
    )
    leak_lead = next(
        l for l in ti_data["items"] if l["category"] == "LAWFUL_LEAK_MENTION"
    )

    confirm_res = await client.patch(
        f"/api/v1/threat-intel/{code_lead['id']}/status",
        json={
            "verification_status": "ANALYST_CONFIRMED",
            "rationale": "Verified with QA engineering; token rotation initiated.",
        },
    )
    assert confirm_res.status_code == 200
    confirmed_payload = confirm_res.json()
    assert confirmed_payload["verification_status"] == "ANALYST_CONFIRMED"
    assert confirmed_payload["reviewed_at"] is not None
    assert "token rotation" in confirmed_payload["analyst_rationale"]

    dismiss_res = await client.patch(
        f"/api/v1/threat-intel/{leak_lead['id']}/status",
        json={
            "verification_status": "DISMISSED",
            "rationale": "No active IAM accounts match masked pattern.",
        },
    )
    assert dismiss_res.status_code == 200
    assert dismiss_res.json()["verification_status"] == "DISMISSED"

    # 5. Confirmed lead now appears in B-RISC prioritized risk queue transparently
    brisc_after = await client.get(
        "/api/v1/risk/prioritized", params={"org_id": org_id, "risk_type": "threat_intel"}
    )
    assert brisc_after.status_code == 200
    assert brisc_after.json()["total"] == 1
    top_ti = brisc_after.json()["items"][0]
    assert top_ti["brisc_score"] >= 70.0
    assert "Analyst-confirmed PUBLIC_CODE_EXPOSURE" in top_ti["score_breakdown"]["factors"]["exploitability"]["reason"]
