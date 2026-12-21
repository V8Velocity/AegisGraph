"""
Demo Role-Based Access Control (RBAC) & Immutable Audit Trail Helpers (Phase 8 — Workstream H).

Supports the `X-Aegis-Role` request header with three enterprise banking roles:
  - `CISO_VIEWER`:    Read-only access (dashboards, evidence, benchmarks, audit trail).
                      Any mutation or scan trigger returns HTTP 403 `RBAC_FORBIDDEN`.
  - `SOC_ANALYST`:    Read + corroborate/dismiss threat-intel leads + create/update
                      remediation tickets + SIEM/ITSM exports.
                      Cannot authorize new scopes or trigger external scans (`403`).
  - `SECURITY_ADMIN`: Full access (scope authorization, scans, tickets, exports).
                      Default when `X-Aegis-Role` header is omitted for backward compatibility.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable, Dict, Optional

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.session import get_db
from app.models.operations import AuditLog


class AegisRole(str, Enum):
    """Supported enterprise banking RBAC roles."""

    CISO_VIEWER = "CISO_VIEWER"
    SOC_ANALYST = "SOC_ANALYST"
    SECURITY_ADMIN = "SECURITY_ADMIN"


_VALID_ROLES = {r.value for r in AegisRole}


def parse_actor_role(raw_header: Optional[str]) -> AegisRole:
    """Resolve `X-Aegis-Role` header safely (defaults to SECURITY_ADMIN when omitted)."""
    if not raw_header or not raw_header.strip():
        return AegisRole.SECURITY_ADMIN
    normalized = raw_header.strip().upper()
    if normalized not in _VALID_ROLES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "INVALID_RBAC_ROLE",
                "provided_role": raw_header,
                "allowed_roles": sorted(_VALID_ROLES),
            },
        )
    return AegisRole(normalized)


def get_actor_role(
    x_aegis_role: Optional[str] = Header(default=None, alias="X-Aegis-Role"),
) -> AegisRole:
    """FastAPI dependency returning the caller's parsed `AegisRole`."""
    return parse_actor_role(x_aegis_role)


async def record_audit_log(
    db: AsyncSession,
    *,
    actor_role: str,
    action_type: str,
    target: str,
    details_json: Optional[Dict[str, Any]] = None,
    org_id: Optional[str] = None,
    commit: bool = False,
) -> AuditLog:
    """Append an immutable row to `audit_logs`."""
    entry = AuditLog(
        org_id=org_id,
        actor_role=actor_role,
        action_type=action_type,
        target=target,
        details_json=details_json or {},
        timestamp=datetime.now(timezone.utc),
    )
    db.add(entry)
    if commit:
        await db.commit()
        await db.refresh(entry)
    return entry


def require_roles(*allowed_roles: AegisRole) -> Callable[..., Any]:
    """
    FastAPI dependency enforcing RBAC. On denial, appends an immutable `RBAC_DENIED`
    audit log entry and raises HTTP 403 `RBAC_FORBIDDEN`.
    """
    allowed_set = set(allowed_roles)
    allowed_labels = sorted(r.value for r in allowed_set)

    async def _guard(
        request: Request,
        role: AegisRole = Depends(get_actor_role),
        db: AsyncSession = Depends(get_db),
    ) -> AegisRole:
        if role not in allowed_set:
            reason = (
                f"Role '{role.value}' is not permitted to perform "
                f"{request.method} {request.url.path}. Required role(s): {', '.join(allowed_labels)}."
            )
            await record_audit_log(
                db,
                actor_role=role.value,
                action_type="RBAC_DENIED",
                target=f"{request.method} {request.url.path}",
                details_json={
                    "required_roles": allowed_labels,
                    "reason": reason,
                },
                commit=True,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={
                    "error": "RBAC_FORBIDDEN",
                    "actor_role": role.value,
                    "required_roles": allowed_labels,
                    "reason": reason,
                },
            )
        return role

    return _guard
