"""Unit tests for mandatory banking safety guardrails."""

from __future__ import annotations

import time

import pytest

from app.core.guardrails import (
    DomainRateLimiter,
    PassiveGuardrail,
    PassivePolicyViolationError,
    ScanMode,
    TargetAllowlist,
    TargetNotAllowedError,
)


def test_allowlist_permits_authorized_domains_and_subdomains() -> None:
    allowlist = TargetAllowlist(
        org_scope=["aubank.in", "*.aubank.in", "203.112.144.0/24"],
        global_scope=["aubank.in", "*.aubank.in", "203.112.144.0/24"],
        enforce_global=True,
    )

    assert allowlist.assert_allowed("aubank.in") == "aubank.in"
    assert allowlist.assert_allowed("NETBANKING.AUBANK.IN.") == "netbanking.aubank.in"
    assert allowlist.assert_allowed("https://uat-cards.aubank.in/login") == "uat-cards.aubank.in"
    assert allowlist.assert_allowed("203.112.144.20") == "203.112.144.20"


@pytest.mark.parametrize(
    "unauthorized_target",
    [
        "google.com",
        "evil-aubank.in",
        "aubank.in.evil.com",
        "127.0.0.1",
        "10.0.0.5",
        "169.254.169.254",
        "192.168.1.10",
        "localhost",
        "db.internal",
        "203.112.145.10",
    ],
)
def test_allowlist_blocks_unauthorized_and_private_targets(unauthorized_target: str) -> None:
    allowlist = TargetAllowlist(
        org_scope=["aubank.in", "*.aubank.in", "203.112.144.0/24"],
        global_scope=["aubank.in", "*.aubank.in", "203.112.144.0/24"],
        enforce_global=True,
        block_private_ips=True,
    )

    with pytest.raises(TargetNotAllowedError):
        allowlist.assert_allowed(unauthorized_target)


def test_global_allowlist_enforces_defense_in_depth() -> None:
    # Even if org DB scope includes attacker.com, global ALLOWED_TARGETS must block it
    allowlist = TargetAllowlist(
        org_scope=["aubank.in", "attacker.com"],
        global_scope=["aubank.in", "*.aubank.in"],
        enforce_global=True,
    )

    assert allowlist.assert_allowed("aubank.in") == "aubank.in"
    with pytest.raises(TargetNotAllowedError) as exc_info:
        allowlist.assert_allowed("attacker.com")
    assert "ALLOWED_TARGETS" in exc_info.value.reason


def test_passive_guardrail_blocks_active_methods_and_port_scanning() -> None:
    allowlist = TargetAllowlist(org_scope=["aubank.in"], global_scope=["aubank.in"])
    guardrail = PassiveGuardrail(allowlist=allowlist, mode=ScanMode.LIVE_PASSIVE)

    assert guardrail.validate_http_method("GET") == "GET"
    assert guardrail.validate_http_method("head") == "HEAD"
    assert guardrail.validate_port(443) == 443
    assert guardrail.validate_port(80) == 80

    with pytest.raises(PassivePolicyViolationError):
        guardrail.validate_http_method("POST")

    with pytest.raises(PassivePolicyViolationError):
        guardrail.validate_http_method("DELETE")

    with pytest.raises(PassivePolicyViolationError):
        guardrail.validate_port(22)

    with pytest.raises(PassivePolicyViolationError):
        guardrail.validate_port(3389)


@pytest.mark.asyncio
async def test_domain_rate_limiter_paces_requests_after_burst() -> None:
    limiter = DomainRateLimiter(rate_per_second=20.0, burst=2)
    t0 = time.monotonic()
    # First 2 tokens consume burst immediately
    assert await limiter.acquire("aubank.in") == 0.0
    assert await limiter.acquire("aubank.in") == 0.0
    # Third token must wait ~0.05s
    waited = await limiter.acquire("aubank.in")
    elapsed = time.monotonic() - t0
    assert waited > 0.0
    assert elapsed >= 0.03
