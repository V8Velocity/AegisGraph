"""
Mandatory Banking Safety Guardrails for AegisGraph.

Every passive discovery collector MUST pass targets through `TargetAllowlist`
and `PassiveGuardrail` prior to issuing any outbound network call.
Zero active exploitation, zero port scanning, strict per-domain rate limiting,
polite User-Agent enforcement, and SSRF protection are enforced here.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple
from urllib.parse import urlparse


class ScanMode(str, Enum):
    """Supported execution modes per discovery scan."""

    LIVE_PASSIVE = "live_passive"
    SNAPSHOT_REPLAY = "snapshot_replay"


class TargetNotAllowedError(PermissionError):
    """Raised whenever a domain, hostname, URL, or IP violates the allowlist."""

    def __init__(
        self,
        target: str,
        reason: str,
        allowed_scope: Optional[Sequence[str]] = None,
    ) -> None:
        self.target = target
        self.reason = reason
        self.allowed_scope = list(allowed_scope or [])
        super().__init__(f"Target '{target}' blocked by AegisGraph guardrail: {reason}")


class PassivePolicyViolationError(PermissionError):
    """Raised if a collector attempts a disallowed HTTP method or non-passive port."""

    def __init__(self, action: str, reason: str) -> None:
        self.action = action
        self.reason = reason
        super().__init__(f"Passive policy violation on '{action}': {reason}")


_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.(?!-)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)
_FORBIDDEN_LOCAL_SUFFIXES = (".local", ".localhost", ".internal", ".lan", ".home.arpa")
_ALLOWED_HTTP_METHODS: Set[str] = {"GET", "HEAD"}
_ALLOWED_PASSIVE_PORTS: Set[int] = {80, 443}


def normalize_target(raw_target: str) -> str:
    """Extract and normalize a hostname or IP address from a raw target or URL."""
    if not raw_target or not raw_target.strip():
        raise TargetNotAllowedError(raw_target or "", "Empty target is not allowed.")

    candidate = raw_target.strip().lower()

    # Strip URL scheme / path / query if a full URL was supplied
    if "://" in candidate:
        parsed = urlparse(candidate)
        candidate = (parsed.hostname or "").lower()
    else:
        # Remove trailing path if present (e.g. aubank.in/login)
        if "/" in candidate and not _is_cidr(candidate):
            candidate = candidate.split("/", 1)[0]
        # Remove port suffix for host:port (avoid breaking IPv6 literals)
        if ":" in candidate and candidate.count(":") == 1:
            host_part, port_part = candidate.rsplit(":", 1)
            if port_part.isdigit():
                candidate = host_part

    # Strip surrounding brackets for IPv6 literals and trailing DNS root dot
    candidate = candidate.strip("[]").rstrip(".")

    # Strip leading wildcard if present in certificate SANs
    if candidate.startswith("*."):
        candidate = candidate[2:]

    if not candidate:
        raise TargetNotAllowedError(raw_target, "Could not parse a valid hostname or IP.")

    return candidate


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_cidr(value: str) -> bool:
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _is_restricted_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP is loopback, private, link-local, multicast, or reserved."""
    return bool(
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def _match_scope_rules(target: str, rules: Sequence[str]) -> bool:
    """Check whether a normalized hostname or IP matches at least one scope rule."""
    if not rules:
        return False

    if _is_ip(target):
        target_ip = ipaddress.ip_address(target)
        for rule in rules:
            r = rule.strip().lower().rstrip(".")
            if not r:
                continue
            if _is_ip(r) and ipaddress.ip_address(r) == target_ip:
                return True
            if _is_cidr(r):
                net = ipaddress.ip_network(r, strict=False)
                if target_ip in net:
                    return True
        return False

    # Hostname matching with strict dot-boundary checks (prevents evil-aubank.in bypass)
    for rule in rules:
        r = rule.strip().lower().rstrip(".")
        if not r or _is_ip(r) or _is_cidr(r):
            continue
        if r.startswith("*."):
            base = r[2:]
            if base and target.endswith(f".{base}"):
                return True
        else:
            if target == r or target.endswith(f".{r}"):
                return True
    return False


class TargetAllowlist:
    """
    Hard-enforced target scope validator combining:
      1. Organization-level `allowed_scope` (from PostgreSQL `organizations` table)
      2. Global `ALLOWED_TARGETS` environment guardrail (defense-in-depth)
      3. SSRF / private-network IP blocking
    """

    def __init__(
        self,
        org_scope: Iterable[str],
        global_scope: Optional[Iterable[str]] = None,
        *,
        enforce_global: bool = True,
        block_private_ips: bool = True,
    ) -> None:
        self.org_scope: List[str] = self._clean_rules(org_scope)
        self.global_scope: List[str] = self._clean_rules(global_scope or [])
        self.enforce_global = enforce_global
        self.block_private_ips = block_private_ips

    @staticmethod
    def _clean_rules(rules: Iterable[str]) -> List[str]:
        cleaned: List[str] = []
        for rule in rules:
            r = rule.strip().lower().rstrip(".")
            if r and r not in cleaned:
                cleaned.append(r)
        return cleaned

    def is_allowed(self, raw_target: str) -> Tuple[bool, str]:
        """Return (True, normalized_target) if permitted, else (False, reason)."""
        try:
            target = normalize_target(raw_target)
        except TargetNotAllowedError as exc:
            return False, exc.reason

        if not self.org_scope:
            return False, "Organization allowed_scope is empty; deny-by-default enforced."

        # Reject localhost and internal DNS suffixes (exempt explicit *.sandbox.local demo scope when allowlisted)
        if self.block_private_ips:
            is_authorized_sandbox = target == "sandbox.local" or target.endswith(".sandbox.local")
            if target == "localhost" or (
                target.endswith(_FORBIDDEN_LOCAL_SUFFIXES) and not is_authorized_sandbox
            ):
                return False, "Localhost and internal hostnames are blocked by SSRF guardrail."

        # Validate IP syntax vs hostname syntax
        if _is_ip(target):
            ip_obj = ipaddress.ip_address(target)
            if self.block_private_ips and _is_restricted_ip(ip_obj):
                return (
                    False,
                    f"IP address '{target}' is in a private, loopback, or reserved range.",
                )
        else:
            if not _HOSTNAME_RE.match(target):
                return False, f"'{target}' is not a valid public hostname or IP address."

        if not _match_scope_rules(target, self.org_scope):
            return (
                False,
                f"Target '{target}' is outside the organization's authorized allowed_scope.",
            )

        if self.enforce_global and self.global_scope:
            if not _match_scope_rules(target, self.global_scope):
                return (
                    False,
                    f"Target '{target}' is outside the global ALLOWED_TARGETS banking guardrail.",
                )

        return True, target

    def assert_allowed(self, raw_target: str) -> str:
        """Validate target and return normalized form, or raise TargetNotAllowedError."""
        allowed, detail = self.is_allowed(raw_target)
        if not allowed:
            raise TargetNotAllowedError(
                target=raw_target,
                reason=detail,
                allowed_scope=self.org_scope,
            )
        return detail

    def assert_ip_safe_for_probe(self, ip_str: str) -> str:
        """
        Verify a resolved IP address is safe before opening a passive HTTP/TLS connection.
        Prevents DNS rebinding attacks targeting localhost, RFC1918, or cloud metadata IPs.
        """
        cleaned = ip_str.strip()
        if not _is_ip(cleaned):
            raise TargetNotAllowedError(cleaned, "Resolved value is not a valid IP address.")
        ip_obj = ipaddress.ip_address(cleaned)
        if self.block_private_ips and _is_restricted_ip(ip_obj):
            raise TargetNotAllowedError(
                cleaned,
                f"Resolved IP '{cleaned}' falls in a restricted/private range (SSRF protection).",
            )
        return cleaned

    def filter_allowed(self, targets: Iterable[str]) -> Tuple[List[str], List[Dict[str, str]]]:
        """Partition targets into (allowed_normalized_targets, rejected_with_reasons)."""
        allowed_list: List[str] = []
        rejected_list: List[Dict[str, str]] = []
        seen: Set[str] = set()

        for raw in targets:
            ok, detail = self.is_allowed(raw)
            if ok:
                if detail not in seen:
                    seen.add(detail)
                    allowed_list.append(detail)
            else:
                rejected_list.append({"target": raw, "reason": detail})

        return allowed_list, rejected_list


class _TokenBucket:
    """Simple monotonic-clock token bucket for a single domain."""

    def __init__(self, rate_per_second: float, capacity: int) -> None:
        self.rate = max(rate_per_second, 0.05)
        self.capacity = float(max(capacity, 1))
        self.tokens = self.capacity
        self.last_refill = time.monotonic()
        self.lock = asyncio.Lock()

    async def acquire(self) -> float:
        """Wait until one token is available and return total sleep time in seconds."""
        waited = 0.0
        async with self.lock:
            while True:
                now = time.monotonic()
                elapsed = now - self.last_refill
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                self.last_refill = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return waited
                sleep_for = (1.0 - self.tokens) / self.rate
                await asyncio.sleep(sleep_for)
                waited += sleep_for


class DomainRateLimiter:
    """Async per-domain token bucket rate limiter enforcing polite passive OSINT."""

    def __init__(self, rate_per_second: float = 1.0, burst: int = 3) -> None:
        self.rate_per_second = rate_per_second
        self.burst = burst
        self._buckets: Dict[str, _TokenBucket] = {}

    def _bucket_for(self, key: str) -> _TokenBucket:
        norm = key.strip().lower()
        bucket = self._buckets.get(norm)
        if bucket is None:
            bucket = _TokenBucket(self.rate_per_second, self.burst)
            self._buckets[norm] = bucket
        return bucket

    async def acquire(self, domain: str) -> float:
        """Acquire a rate-limit token for `domain`."""
        return await self._bucket_for(domain).acquire()


@dataclass
class PassiveGuardrail:
    """
    Unified guardrail injected into every passive discovery collector.

    Enforces:
      - Hard TargetAllowlist validation before every outbound request
      - Per-domain token-bucket rate limiting
      - Polite User-Agent header
      - Strict passive-only HTTP methods (GET/HEAD) and ports (80/443)
      - Execution mode tracking (`live_passive` vs `snapshot_replay`)
    """

    allowlist: TargetAllowlist
    mode: ScanMode = ScanMode.SNAPSHOT_REPLAY
    rate_limiter: DomainRateLimiter = field(default_factory=DomainRateLimiter)
    user_agent: str = (
        "AegisGraph-EASM/1.0 (+https://aegisgraph.local; Authorized-Passive-Security-Discovery)"
    )
    http_timeout_seconds: float = 8.0
    dns_timeout_seconds: float = 5.0
    ct_timeout_seconds: float = 15.0
    max_hosts_per_scan: int = 100

    def validate_target(self, raw_target: str) -> str:
        """Synchronously enforce TargetAllowlist on a target."""
        return self.allowlist.assert_allowed(raw_target)

    def validate_http_method(self, method: str) -> str:
        """Ensure only passive read-only HTTP methods (GET, HEAD) are used."""
        upper = method.strip().upper()
        if upper not in _ALLOWED_HTTP_METHODS:
            raise PassivePolicyViolationError(
                action=f"HTTP {upper}",
                reason=f"Only passive HTTP methods {sorted(_ALLOWED_HTTP_METHODS)} are allowed.",
            )
        return upper

    def validate_port(self, port: int) -> int:
        """Prevent arbitrary port scanning; restrict to standard HTTP/HTTPS metadata ports."""
        if port not in _ALLOWED_PASSIVE_PORTS:
            raise PassivePolicyViolationError(
                action=f"TCP port {port}",
                reason=f"Port scanning is forbidden. Only ports {sorted(_ALLOWED_PASSIVE_PORTS)} are permitted.",
            )
        return port

    async def prepare_outbound(
        self,
        raw_target: str,
        *,
        rate_key: Optional[str] = None,
        method: Optional[str] = None,
        port: Optional[int] = None,
    ) -> str:
        """
        Mandatory pre-flight check invoked before any outbound collector call.
        Validates allowlist, passive policy (method/port), and consumes a rate-limit token.
        """
        normalized = self.validate_target(raw_target)
        if method is not None:
            self.validate_http_method(method)
        if port is not None:
            self.validate_port(port)

        if self.mode == ScanMode.LIVE_PASSIVE:
            await self.rate_limiter.acquire(rate_key or normalized)

        return normalized

    @property
    def default_headers(self) -> Dict[str, str]:
        """Standard polite headers attached to every passive HTTP request."""
        return {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/json;q=0.9,*/*;q=0.8",
        }
