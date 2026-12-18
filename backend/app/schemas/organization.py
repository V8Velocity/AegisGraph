"""Pydantic v2 schemas for Organization registration and responses."""

from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator


class OrganizationCreate(BaseModel):
    """Payload to register an authorized target organization and CMDB seed inventory."""

    name: str = Field(..., min_length=2, max_length=255, examples=["AU Small Finance Bank"])
    primary_domains: List[str] = Field(
        ...,
        min_length=1,
        examples=[["aubank.in", "aubank.co.in"]],
        description="Primary apex domains owned by the organization.",
    )
    allowed_scope: List[str] = Field(
        ...,
        min_length=1,
        examples=[["aubank.in", "*.aubank.in"]],
        description="Explicitly authorized domains, wildcards, or CIDRs permitted for passive discovery.",
    )
    known_inventory: List[str] = Field(
        default_factory=list,
        examples=[["aubank.in", "netbanking.aubank.in", "api.aubank.in"]],
        description="Optional CMDB known-asset list used to flag uninventoried Shadow Assets.",
    )
    expected_tls_orgs: List[str] = Field(
        default_factory=list,
        examples=[["AU Small Finance Bank Limited"]],
        description="Optional expected TLS Certificate Subject Organization (O) values.",
    )
    brand_favicon_hashes: List[str] = Field(
        default_factory=list,
        examples=[["-1492837461"]],
        description="Optional known Shodan-compatible MurmurHash3 favicon hashes.",
    )

    @field_validator("primary_domains", "allowed_scope", "known_inventory")
    @classmethod
    def _normalize_domain_lists(cls, values: List[str]) -> List[str]:
        cleaned: List[str] = []
        for item in values:
            norm = item.strip().lower().rstrip(".")
            if norm and norm not in cleaned:
                cleaned.append(norm)
        return cleaned


class OrganizationResponse(BaseModel):
    """Serialized Organization record."""

    model_config = ConfigDict(from_attributes=True)

    id: str
    name: str
    primary_domains: List[str]
    allowed_scope: List[str]
    known_inventory: List[str]
    expected_tls_orgs: List[str]
    brand_favicon_hashes: List[str]
    created_at: datetime
    updated_at: datetime
