"""Unit tests for Phase 4 Supply-Chain Mapper (3rd/4th-Party, SRI, CSP) & Breach Simulator."""

from __future__ import annotations

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.guardrails import ScanMode
from app.models.asset import Asset
from app.models.api_inventory import APIInventory
from app.models.organization import Organization
from app.models.third_party import ThirdParty, VendorTier
from app.services.graph.attack_graph import AttackGraphService
from app.services.supply_chain.vendor_mapper import (
    AssetSupplyChainInput,
    VendorMapper,
    inspect_csp_script_strictness,
)


@pytest.mark.asyncio
async def test_vendor_mapper_detects_3rd_4th_party_missing_sri_and_permissive_csp() -> None:
    mapper = VendorMapper(primary_domains=["aubank.in"])
    inputs = [
        AssetSupplyChainInput(
            hostname="aubank.in",
            environment="Production",
            is_shadow=False,
            html_body=(
                '<script src="https://wchat.freshchat.com/js/widget.js"></script>'
                '<script src="https://cdn.jsdelivr.net/npm/safe@1.0/a.js" '
                'integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC"></script>'
            ),
            csp_header="default-src 'self'; script-src 'self' 'unsafe-inline' https://wchat.freshchat.com",
            cname_records=["aubank.in.edgekey.net"],
            mx_records=["aubank-in.mail.protection.outlook.com"],
            txt_records=["v=spf1 include:spf.protection.outlook.com -all"],
        ),
        AssetSupplyChainInput(
            hostname="netbanking.aubank.in",
            environment="Production",
            is_shadow=False,
            html_body='<script src="https://wchat.freshchat.com/js/widget.js"></script>',
            csp_header="default-src 'self'; script-src 'self' https://wchat.freshchat.com",
        ),
    ]

    vendors, edges = await mapper.discover_supply_chain(inputs, mode=ScanMode.SNAPSHOT_REPLAY)
    by_domain = {v.domain: v for v in vendors}

    # 3rd-party Freshchat loaded across 2 Prod portals without SRI + permissive CSP -> high risk
    freshchat = by_domain["wchat.freshchat.com"]
    assert freshchat.tier == VendorTier.THIRD_PARTY.value
    assert freshchat.risk_score >= 80.0
    fc_codes = {rf["code"] for rf in freshchat.risk_factors_json}
    assert {"MISSING_SRI_HASH", "PERMISSIVE_CSP_SCRIPT_SRC", "SHARED_ACROSS_PROD_PORTALS"}.issubset(fc_codes)

    # 3rd-party jsDelivr script WITH SRI hash does NOT get MISSING_SRI_HASH
    jsdelivr = by_domain["cdn.jsdelivr.net"]
    jsd_codes = {rf["code"] for rf in jsdelivr.risk_factors_json}
    assert "MISSING_SRI_HASH" not in jsd_codes

    # 4th-party transitive hop from Freshchat -> cdnjs.cloudflare.com
    cdnjs = by_domain["cdnjs.cloudflare.com"]
    assert cdnjs.tier == VendorTier.FOURTH_PARTY.value
    assert "wchat.freshchat.com" in cdnjs.evidence_json["parent_third_parties"]
    assert "netbanking.aubank.in" in cdnjs.evidence_json["impacted_prod_assets"]

    # Confirm transitive 3rd-party -> 4th-party edge exists
    assert any(
        e.source_kind == "third_party"
        and e.source_key == "wchat.freshchat.com"
        and e.target_domain == "cdnjs.cloudflare.com"
        for e in edges
    )

    csp_strict = inspect_csp_script_strictness(
        "default-src 'self'; script-src 'self' 'unsafe-inline' *"
    )
    assert csp_strict["is_permissive"] is True
    assert len(csp_strict["issues"]) == 2


@pytest.mark.asyncio
async def test_attack_graph_transitive_breach_simulation_4th_party_blast_radius(
    db_session: AsyncSession,
) -> None:
    org = Organization(
        name="Test Bank",
        primary_domains=["testbank.in"],
        allowed_scope=["testbank.in", "*.testbank.in"],
    )
    db_session.add(org)
    await db_session.flush()

    prod_nb = Asset(
        org_id=org.id,
        hostname="netbanking.testbank.in",
        asset_type="portal",
        environment="Production",
        is_shadow=False,
        attribution_confidence=0.98,
    )
    prod_web = Asset(
        org_id=org.id,
        hostname="testbank.in",
        asset_type="domain",
        environment="Production",
        is_shadow=False,
        attribution_confidence=0.99,
    )
    db_session.add_all([prod_nb, prod_web])
    await db_session.flush()

    nb_api = APIInventory(
        org_id=org.id,
        asset_id=prod_nb.id,
        endpoint_url="https://netbanking.testbank.in/api/v1/transfer",
        protocol="REST",
        auth_mechanism="Session Cookie",
        is_documented=False,
        is_shadow_api=True,
        exposure_level="Public",
        discovery_source="JS_AST_Bundle",
        confidence_score=0.92,
    )
    db_session.add(nb_api)

    mapper = VendorMapper(primary_domains=["testbank.in"])
    vendors, sc_edges = await mapper.discover_supply_chain(
        [
            AssetSupplyChainInput(
                hostname="netbanking.testbank.in",
                environment="Production",
                is_shadow=False,
                html_body='<script src="https://wchat.freshchat.com/js/widget.js"></script>',
            ),
            AssetSupplyChainInput(
                hostname="testbank.in",
                environment="Production",
                is_shadow=False,
                html_body='<script src="https://wchat.freshchat.com/js/widget.js"></script>',
            ),
        ],
        mode=ScanMode.SNAPSHOT_REPLAY,
    )
    for v in vendors:
        db_session.add(
            ThirdParty(
                org_id=org.id,
                vendor_name=v.vendor_name,
                domain=v.domain,
                category=v.category,
                tier=v.tier,
                risk_score=v.risk_score,
                risk_factors_json=v.risk_factors_json,
                evidence_json=v.evidence_json,
            )
        )
    await db_session.flush()

    graph_svc = AttackGraphService(db_session)
    synced = await graph_svc.sync_org_edges(org_id=org.id, supply_chain_edges=sc_edges)
    await db_session.commit()
    assert synced >= 6

    # Simulate breach starting at 4th-Party cdnjs.cloudflare.com!
    sim = await graph_svc.simulate_breach(org.id, "cdnjs.cloudflare.com")
    summary = sim["blast_radius_summary"]

    assert sim["simulated_entry_node"]["metadata"]["tier"] == "4th-Party"
    assert summary["impacted_third_party_count"] == 1
    assert summary["impacted_asset_count"] == 2
    assert summary["impacted_production_asset_count"] == 2
    assert summary["impacted_api_count"] == 1
    assert "netbanking.testbank.in" in summary["impacted_assets"]
    assert "testbank.in" in summary["impacted_assets"]

    # Highest-criticality attack path should target netbanking.testbank.in -> transfer API
    top_path = sim["attack_paths"][0]
    assert top_path["business_criticality"] >= 95.0
    assert "cdnjs.cloudflare.com" in top_path["path_summary"]
    assert "wchat.freshchat.com" in top_path["path_summary"]
    assert "netbanking.testbank.in" in top_path["path_summary"]
    assert any("SRI" in step for step in sim["remediation_playbook"])
