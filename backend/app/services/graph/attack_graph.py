"""
Interactive Attack Surface Graph Engine & What-If Breach Simulator (Phase 4 — Task 4).

Backed by NetworkX + PostgreSQL `dependency_edges` (zero extra infrastructure cost),
with a clean `GraphStoreAdapter` interface allowing drop-in Neo4j integration if desired.

Supports:
  - Materializing typed edges:
      Organization --OWNS--> Asset
      Asset --EXPOSES_API--> API
      Asset --RUNS_TECH--> Technology --HAS_CVE--> Vulnerability
      Asset --HOSTS_SCRIPT / DEPENDS_ON / ROUTES_VIA--> ThirdParty (3rd-Party)
      ThirdParty (3rd-Party) --DEPENDS_ON / ROUTES_VIA--> ThirdParty (4th-Party)
  - Full Attack Surface Graph JSON export (`nodes`, `edges`, `stats`)
  - `simulate_breach(org_id, vendor_or_node_id)`: directed transitive blast-radius
    traversal returning impacted assets/APIs, ranked attack paths by business
    criticality, plain-English impact narrative, and concrete remediation steps.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

import networkx as nx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.api_inventory import APIInventory
from app.models.asset import Asset
from app.models.dependency_edge import DependencyEdge, EdgeRelationship, GraphNodeType
from app.models.organization import Organization
from app.models.technology import Technology
from app.models.third_party import ThirdParty, VendorTier
from app.models.vulnerability import Vulnerability
from app.services.supply_chain.vendor_mapper import SupplyChainEdgeCandidate


def make_node_id(node_type: str, raw_id: str) -> str:
    """Create a globally unique typed graph node key, e.g. 'third_party:<uuid>'."""
    return f"{node_type}:{raw_id}"


def compute_asset_business_criticality(
    hostname: str,
    environment: str,
    asset_type: str,
) -> float:
    """Assign 0–100 banking business criticality score for path ranking & B-RISC."""
    host = hostname.lower()
    env = (environment or "Unknown").lower()

    if any(kw in host for kw in ("netbanking", "banking", "pay", "payment", "auth", "sso", "login")):
        base = 96.0
    elif host.startswith("api.") or "-api." in host:
        base = 90.0
    elif asset_type == "domain":
        base = 86.0
    elif any(kw in host for kw in ("partner", "vendor", "dsa", "corporate", "cards")):
        base = 78.0
    elif asset_type == "bucket":
        base = 65.0
    else:
        base = 70.0

    # Non-production environments carry lower direct core-banking criticality than Prod,
    # though exposed UAT portals with customer/card data remain significant.
    if env == "production":
        return min(100.0, base)
    if env in {"uat", "staging"}:
        return round(max(55.0, base - 16.0), 1)
    if env in {"qa", "testing", "sandbox", "development"}:
        return round(max(45.0, base - 22.0), 1)
    return round(max(50.0, base - 10.0), 1)


class GraphStoreAdapter(ABC):
    """Abstract graph backend interface (PostgreSQL+NetworkX default, Neo4j pluggable)."""

    backend_name: str = "networkx"

    @abstractmethod
    async def load_graph(self, org_id: str) -> Tuple[Organization, nx.DiGraph]:
        """Load the full typed directed Attack Surface Graph for an organization."""


class PostgresNetworkXAdapter(GraphStoreAdapter):
    """Default zero-extra-DB graph engine backed by PostgreSQL tables + NetworkX."""

    backend_name = "networkx"

    def __init__(self, db: AsyncSession) -> None:
        self.db = db

    async def load_graph(self, org_id: str) -> Tuple[Organization, nx.DiGraph]:
        org = (
            await self.db.execute(select(Organization).where(Organization.id == org_id))
        ).scalar_one_or_none()
        if org is None:
            raise LookupError(f"Organization '{org_id}' not found.")

        graph = nx.DiGraph()

        # 1. Organization root node
        org_nid = make_node_id(GraphNodeType.ORGANIZATION.value, org.id)
        graph.add_node(
            org_nid,
            raw_id=org.id,
            node_type=GraphNodeType.ORGANIZATION.value,
            label=org.name,
            risk_score=0.0,
            metadata={"primary_domains": org.primary_domains or []},
        )

        # 2. Assets
        assets = (
            await self.db.execute(select(Asset).where(Asset.org_id == org.id))
        ).scalars().all()
        asset_by_id: Dict[str, Asset] = {}
        for asset in assets:
            asset_by_id[asset.id] = asset
            nid = make_node_id(GraphNodeType.ASSET.value, asset.id)
            crit = compute_asset_business_criticality(
                asset.hostname, asset.environment, asset.asset_type
            )
            graph.add_node(
                nid,
                raw_id=asset.id,
                node_type=GraphNodeType.ASSET.value,
                label=asset.hostname,
                risk_score=round(
                    min(
                        100.0,
                        (25.0 if asset.is_shadow else 0.0)
                        + (35.0 if asset.is_exposed_non_prod else 0.0)
                        + (20.0 if not asset.cdn_waf else 0.0)
                        + 15.0,
                    ),
                    1,
                ),
                metadata={
                    "hostname": asset.hostname,
                    "asset_type": asset.asset_type,
                    "environment": asset.environment,
                    "is_shadow": asset.is_shadow,
                    "is_exposed_non_prod": asset.is_exposed_non_prod,
                    "cdn_waf": asset.cdn_waf,
                    "cloud_provider": asset.cloud_provider,
                    "business_criticality": crit,
                },
            )

        # 3. APIs
        apis = (
            await self.db.execute(select(APIInventory).where(APIInventory.org_id == org.id))
        ).scalars().all()
        for api in apis:
            nid = make_node_id(GraphNodeType.API.value, api.id)
            graph.add_node(
                nid,
                raw_id=api.id,
                node_type=GraphNodeType.API.value,
                label=api.endpoint_url,
                risk_score=round(
                    min(
                        100.0,
                        (35.0 if api.is_shadow_api else 10.0)
                        + (40.0 if api.exposure_level == "Internal-Leaked" else 15.0),
                    ),
                    1,
                ),
                metadata={
                    "endpoint_url": api.endpoint_url,
                    "protocol": api.protocol,
                    "auth_mechanism": api.auth_mechanism,
                    "is_shadow_api": api.is_shadow_api,
                    "exposure_level": api.exposure_level,
                    "discovery_source": api.discovery_source,
                    "asset_id": api.asset_id,
                },
            )

        # 4. Technologies
        asset_ids = list(asset_by_id.keys())
        if asset_ids:
            techs = (
                await self.db.execute(
                    select(Technology).where(Technology.asset_id.in_(asset_ids))
                )
            ).scalars().all()
            for tech in techs:
                nid = make_node_id(GraphNodeType.TECHNOLOGY.value, tech.id)
                label = (
                    f"{tech.product_name} {tech.raw_version}"
                    if tech.raw_version
                    else tech.product_name
                )
                graph.add_node(
                    nid,
                    raw_id=tech.id,
                    node_type=GraphNodeType.TECHNOLOGY.value,
                    label=label,
                    risk_score=40.0 if tech.version_changed else 20.0,
                    metadata={
                        "product_name": tech.product_name,
                        "raw_version": tech.raw_version,
                        "category": tech.category,
                        "normalized_cpe": tech.normalized_cpe,
                        "asset_id": tech.asset_id,
                    },
                )

            # 5. Vulnerabilities
            vulns = (
                await self.db.execute(
                    select(Vulnerability).where(Vulnerability.asset_id.in_(asset_ids))
                )
            ).scalars().all()
            for vuln in vulns:
                nid = make_node_id(GraphNodeType.VULNERABILITY.value, vuln.id)
                v_risk = min(
                    100.0,
                    ((vuln.cvss_score or 5.0) * 6.0)
                    + (30.0 if vuln.is_cisa_kev else 0.0)
                    + ((vuln.epss_score or 0.0) * 20.0),
                )
                if vuln.ai_verdict == "Likely False Positive":
                    v_risk = round(v_risk * 0.15, 1)
                elif vuln.ai_verdict == "Mitigated by Edge/WAF":
                    v_risk = round(v_risk * 0.45, 1)
                graph.add_node(
                    nid,
                    raw_id=vuln.id,
                    node_type=GraphNodeType.VULNERABILITY.value,
                    label=vuln.cve_id,
                    risk_score=round(v_risk, 1),
                    metadata={
                        "cve_id": vuln.cve_id,
                        "cvss_score": vuln.cvss_score,
                        "epss_score": vuln.epss_score,
                        "is_cisa_kev": vuln.is_cisa_kev,
                        "ai_verdict": vuln.ai_verdict,
                        "asset_id": vuln.asset_id,
                        "technology_id": vuln.technology_id,
                    },
                )

        # 6. Third-Party & 4th-Party Vendors
        vendors = (
            await self.db.execute(select(ThirdParty).where(ThirdParty.org_id == org.id))
        ).scalars().all()
        for vendor in vendors:
            nid = make_node_id(GraphNodeType.THIRD_PARTY.value, vendor.id)
            graph.add_node(
                nid,
                raw_id=vendor.id,
                node_type=GraphNodeType.THIRD_PARTY.value,
                label=f"{vendor.vendor_name} ({vendor.domain})",
                risk_score=round(vendor.risk_score, 1),
                metadata={
                    "vendor_name": vendor.vendor_name,
                    "domain": vendor.domain,
                    "category": vendor.category,
                    "tier": vendor.tier,
                    "risk_factors": vendor.risk_factors_json or [],
                    "evidence": vendor.evidence_json or {},
                },
            )

        # 7. Persisted Dependency Edges
        dep_edges = (
            await self.db.execute(
                select(DependencyEdge).where(DependencyEdge.org_id == org.id)
            )
        ).scalars().all()
        for edge in dep_edges:
            src_nid = make_node_id(edge.source_type, edge.source_id)
            tgt_nid = make_node_id(edge.target_type, edge.target_id)
            if src_nid in graph and tgt_nid in graph:
                graph.add_edge(
                    src_nid,
                    tgt_nid,
                    edge_id=edge.id,
                    relationship=edge.relationship,
                    confidence_score=edge.confidence_score,
                    evidence_json=edge.evidence_json or {},
                )

        return org, graph


class Neo4jAdapterStub(GraphStoreAdapter):
    """Pluggable Neo4j adapter hook (delegates to PostgreSQL+NetworkX unless Neo4j driver wired)."""

    backend_name = "neo4j"

    def __init__(self, db: AsyncSession, uri: str) -> None:
        self._fallback = PostgresNetworkXAdapter(db)
        self.uri = uri

    async def load_graph(self, org_id: str) -> Tuple[Organization, nx.DiGraph]:
        return await self._fallback.load_graph(org_id)


class AttackGraphService:
    """Builds, syncs, queries, and simulates breaches over the AegisGraph Attack Surface Graph."""

    def __init__(self, db: AsyncSession, *, graph_backend: str = "networkx") -> None:
        self.db = db
        self.adapter: GraphStoreAdapter = (
            PostgresNetworkXAdapter(db)
            if graph_backend != "neo4j"
            else Neo4jAdapterStub(db, uri="")
        )

    async def _upsert_edge(
        self,
        *,
        org_id: str,
        source_type: str,
        source_id: str,
        target_type: str,
        target_id: str,
        relationship: str,
        confidence_score: float,
        evidence_json: Dict[str, Any],
        now: datetime,
    ) -> None:
        stmt = select(DependencyEdge).where(
            DependencyEdge.org_id == org_id,
            DependencyEdge.source_type == source_type,
            DependencyEdge.source_id == source_id,
            DependencyEdge.target_type == target_type,
            DependencyEdge.target_id == target_id,
            DependencyEdge.relationship == relationship,
        )
        existing = (await self.db.execute(stmt)).scalar_one_or_none()
        if existing is None:
            self.db.add(
                DependencyEdge(
                    org_id=org_id,
                    source_type=source_type,
                    source_id=source_id,
                    target_type=target_type,
                    target_id=target_id,
                    relationship=relationship,
                    confidence_score=round(confidence_score, 4),
                    evidence_json=evidence_json,
                    created_at=now,
                    updated_at=now,
                )
            )
        else:
            existing.confidence_score = round(confidence_score, 4)
            existing.evidence_json = evidence_json
            existing.updated_at = now

    async def sync_org_edges(
        self,
        *,
        org_id: str,
        supply_chain_edges: Sequence[SupplyChainEdgeCandidate],
    ) -> int:
        """Materialize all typed Attack Surface Graph edges into `dependency_edges`."""
        now = datetime.now(timezone.utc)
        edge_count = 0

        assets = (
            await self.db.execute(select(Asset).where(Asset.org_id == org_id))
        ).scalars().all()
        asset_by_hostname = {a.hostname.lower(): a for a in assets}
        asset_ids = [a.id for a in assets]

        # 1. Organization --OWNS--> Asset
        for asset in assets:
            await self._upsert_edge(
                org_id=org_id,
                source_type=GraphNodeType.ORGANIZATION.value,
                source_id=org_id,
                target_type=GraphNodeType.ASSET.value,
                target_id=asset.id,
                relationship=EdgeRelationship.OWNS.value,
                confidence_score=asset.attribution_confidence,
                evidence_json={
                    "hostname": asset.hostname,
                    "is_shadow": asset.is_shadow,
                    "environment": asset.environment,
                },
                now=now,
            )
            edge_count += 1

        # 2. Asset --EXPOSES_API--> API
        apis = (
            await self.db.execute(select(APIInventory).where(APIInventory.org_id == org_id))
        ).scalars().all()
        for api in apis:
            await self._upsert_edge(
                org_id=org_id,
                source_type=GraphNodeType.ASSET.value,
                source_id=api.asset_id,
                target_type=GraphNodeType.API.value,
                target_id=api.id,
                relationship=EdgeRelationship.EXPOSES_API.value,
                confidence_score=api.confidence_score,
                evidence_json={
                    "endpoint_url": api.endpoint_url,
                    "is_shadow_api": api.is_shadow_api,
                    "discovery_source": api.discovery_source,
                },
                now=now,
            )
            edge_count += 1

        # 3. Asset --RUNS_TECH--> Technology & Technology --HAS_CVE--> Vulnerability
        if asset_ids:
            techs = (
                await self.db.execute(
                    select(Technology).where(Technology.asset_id.in_(asset_ids))
                )
            ).scalars().all()
            for tech in techs:
                await self._upsert_edge(
                    org_id=org_id,
                    source_type=GraphNodeType.ASSET.value,
                    source_id=tech.asset_id,
                    target_type=GraphNodeType.TECHNOLOGY.value,
                    target_id=tech.id,
                    relationship=EdgeRelationship.RUNS_TECH.value,
                    confidence_score=tech.confidence_score,
                    evidence_json={
                        "product_name": tech.product_name,
                        "raw_version": tech.raw_version,
                        "normalized_cpe": tech.normalized_cpe,
                    },
                    now=now,
                )
                edge_count += 1

            vulns = (
                await self.db.execute(
                    select(Vulnerability).where(Vulnerability.asset_id.in_(asset_ids))
                )
            ).scalars().all()
            for vuln in vulns:
                await self._upsert_edge(
                    org_id=org_id,
                    source_type=GraphNodeType.TECHNOLOGY.value,
                    source_id=vuln.technology_id,
                    target_type=GraphNodeType.VULNERABILITY.value,
                    target_id=vuln.id,
                    relationship=EdgeRelationship.HAS_CVE.value,
                    confidence_score=vuln.ai_confidence,
                    evidence_json={
                        "cve_id": vuln.cve_id,
                        "ai_verdict": vuln.ai_verdict,
                        "is_cisa_kev": vuln.is_cisa_kev,
                    },
                    now=now,
                )
                edge_count += 1

        # 4. Supply Chain Edges: Asset -> 3rd-Party & 3rd-Party -> 4th-Party
        vendors = (
            await self.db.execute(select(ThirdParty).where(ThirdParty.org_id == org_id))
        ).scalars().all()
        vendor_by_domain = {v.domain.lower(): v for v in vendors}

        for sc_edge in supply_chain_edges:
            target_vendor = vendor_by_domain.get(sc_edge.target_domain.lower())
            if target_vendor is None:
                continue

            if sc_edge.source_kind == "asset":
                src_asset = asset_by_hostname.get(sc_edge.source_key.lower())
                if src_asset is None:
                    continue
                await self._upsert_edge(
                    org_id=org_id,
                    source_type=GraphNodeType.ASSET.value,
                    source_id=src_asset.id,
                    target_type=GraphNodeType.THIRD_PARTY.value,
                    target_id=target_vendor.id,
                    relationship=sc_edge.relationship,
                    confidence_score=sc_edge.confidence_score,
                    evidence_json=sc_edge.evidence_json,
                    now=now,
                )
                edge_count += 1
            elif sc_edge.source_kind == "third_party":
                src_vendor = vendor_by_domain.get(sc_edge.source_key.lower())
                if src_vendor is None:
                    continue
                await self._upsert_edge(
                    org_id=org_id,
                    source_type=GraphNodeType.THIRD_PARTY.value,
                    source_id=src_vendor.id,
                    target_type=GraphNodeType.THIRD_PARTY.value,
                    target_id=target_vendor.id,
                    relationship=sc_edge.relationship,
                    confidence_score=sc_edge.confidence_score,
                    evidence_json=sc_edge.evidence_json,
                    now=now,
                )
                edge_count += 1

        await self.db.flush()
        return edge_count

    async def get_graph_payload(self, org_id: str) -> Dict[str, Any]:
        """Serialize the full Attack Surface Graph into UI-ready nodes, edges, and stats."""
        org, graph = await self.adapter.load_graph(org_id)

        nodes_out: List[Dict[str, Any]] = []
        node_type_counts: Dict[str, int] = {}
        third_party_count = 0
        fourth_party_count = 0

        for nid, attrs in graph.nodes(data=True):
            ntype = attrs["node_type"]
            node_type_counts[ntype] = node_type_counts.get(ntype, 0) + 1
            if ntype == GraphNodeType.THIRD_PARTY.value:
                tier = (attrs.get("metadata") or {}).get("tier")
                if tier == VendorTier.FOURTH_PARTY.value:
                    fourth_party_count += 1
                else:
                    third_party_count += 1
            nodes_out.append(
                {
                    "id": nid,
                    "raw_id": attrs["raw_id"],
                    "node_type": ntype,
                    "label": attrs["label"],
                    "risk_score": attrs.get("risk_score", 0.0),
                    "metadata": attrs.get("metadata") or {},
                }
            )

        edges_out: List[Dict[str, Any]] = []
        rel_counts: Dict[str, int] = {}
        for src, tgt, attrs in graph.edges(data=True):
            rel = attrs["relationship"]
            rel_counts[rel] = rel_counts.get(rel, 0) + 1
            edges_out.append(
                {
                    "id": attrs.get("edge_id") or f"{src}->{tgt}:{rel}",
                    "source": src,
                    "target": tgt,
                    "relationship": rel,
                    "confidence_score": attrs.get("confidence_score", 1.0),
                    "evidence_json": attrs.get("evidence_json") or {},
                }
            )

        return {
            "org_id": org.id,
            "org_name": org.name,
            "backend": self.adapter.backend_name,
            "nodes": nodes_out,
            "edges": edges_out,
            "stats": {
                "total_nodes": len(nodes_out),
                "total_edges": len(edges_out),
                "nodes_by_type": node_type_counts,
                "edges_by_relationship": rel_counts,
                "third_party_vendors": third_party_count,
                "fourth_party_vendors": fourth_party_count,
            },
        }

    @staticmethod
    def _resolve_start_node(graph: nx.DiGraph, query: str) -> Optional[str]:
        q = query.strip()
        q_lower = q.lower()

        # 1. Exact composite node id
        if q in graph:
            return q

        # 2. Match raw UUID, domain, hostname, CVE ID, or vendor name
        for nid, attrs in graph.nodes(data=True):
            meta = attrs.get("metadata") or {}
            if attrs.get("raw_id") == q:
                return nid
            if str(attrs.get("label", "")).lower() == q_lower:
                return nid
            for field_key in ("domain", "hostname", "vendor_name", "cve_id", "endpoint_url"):
                val = str(meta.get(field_key) or "").lower()
                if val and val == q_lower:
                    return nid

        # 3. Partial substring match on vendor_name / domain / hostname
        for nid, attrs in graph.nodes(data=True):
            meta = attrs.get("metadata") or {}
            if q_lower in str(attrs.get("label", "")).lower() or q_lower in str(
                meta.get("domain") or ""
            ).lower():
                return nid

        return None

    @staticmethod
    def _build_impact_graph(graph: nx.DiGraph) -> nx.DiGraph:
        """
        Build a directed compromise-propagation graph where edges point in the
        direction an attacker's blast radius flows:
          4th-Party -> 3rd-Party -> Bank Asset -> Bank API
          CVE -> Technology -> Bank Asset -> Bank API
        """
        impact = nx.DiGraph()
        for nid, attrs in graph.nodes(data=True):
            impact.add_node(nid, **attrs)

        for src, tgt, attrs in graph.edges(data=True):
            rel = attrs["relationship"]
            # Reverse dependency edges so compromise flows upstream -> downstream victim!
            if rel in {
                EdgeRelationship.HOSTS_SCRIPT.value,
                EdgeRelationship.DEPENDS_ON.value,
                EdgeRelationship.ROUTES_VIA.value,
                EdgeRelationship.RUNS_TECH.value,
                EdgeRelationship.HAS_CVE.value,
            }:
                impact.add_edge(tgt, src, original_direction="reverse", **attrs)
            elif rel == EdgeRelationship.EXPOSES_API.value:
                impact.add_edge(src, tgt, original_direction="forward", **attrs)

        return impact

    async def simulate_breach(
        self,
        org_id: str,
        vendor_or_node_id: str,
    ) -> Dict[str, Any]:
        """
        Simulate a compromise of any 4th-party, 3rd-party, CVE, technology, or asset
        and compute full blast radius, ranked attack paths, narrative, and remediation.
        """
        org, graph = await self.adapter.load_graph(org_id)
        start_nid = self._resolve_start_node(graph, vendor_or_node_id)
        if start_nid is None:
            raise LookupError(
                f"Node or vendor '{vendor_or_node_id}' was not found in the Attack Surface Graph for org '{org_id}'."
            )

        impact_graph = self._build_impact_graph(graph)
        reachable: Set[str] = set(nx.descendants(impact_graph, start_nid))
        blast_node_ids = {start_nid} | reachable

        blast_nodes: List[Dict[str, Any]] = []
        impacted_assets: List[Dict[str, Any]] = []
        impacted_apis: List[Dict[str, Any]] = []
        impacted_third_parties: List[Dict[str, Any]] = []

        for nid in sorted(blast_node_ids):
            attrs = graph.nodes[nid]
            node_dict = {
                "id": nid,
                "raw_id": attrs["raw_id"],
                "node_type": attrs["node_type"],
                "label": attrs["label"],
                "risk_score": attrs.get("risk_score", 0.0),
                "metadata": attrs.get("metadata") or {},
            }
            blast_nodes.append(node_dict)
            if nid != start_nid:
                if attrs["node_type"] == GraphNodeType.ASSET.value:
                    impacted_assets.append(node_dict)
                elif attrs["node_type"] == GraphNodeType.API.value:
                    impacted_apis.append(node_dict)
                elif attrs["node_type"] == GraphNodeType.THIRD_PARTY.value:
                    impacted_third_parties.append(node_dict)

        blast_edges: List[Dict[str, Any]] = []
        for u, v, attrs in impact_graph.edges(data=True):
            if u in blast_node_ids and v in blast_node_ids:
                blast_edges.append(
                    {
                        "source": u,
                        "target": v,
                        "relationship": attrs["relationship"],
                        "evidence_json": attrs.get("evidence_json") or {},
                    }
                )

        # Enumerate attack paths ending at impacted bank assets or APIs and rank by criticality
        terminal_targets = [
            n["id"]
            for n in [*impacted_apis, *impacted_assets]
        ]
        # If the breached node itself is an asset with no downstream APIs, include self path
        if not terminal_targets and graph.nodes[start_nid]["node_type"] == GraphNodeType.ASSET.value:
            terminal_targets = [start_nid]

        attack_paths: List[Dict[str, Any]] = []
        seen_path_keys: Set[Tuple[str, ...]] = set()

        for target_nid in terminal_targets:
            if target_nid == start_nid:
                paths_iter = [[start_nid]]
            else:
                paths_iter = list(
                    nx.all_simple_paths(impact_graph, source=start_nid, target=target_nid, cutoff=6)
                )[:5]

            for path in paths_iter:
                path_key = tuple(path)
                if path_key in seen_path_keys:
                    continue
                seen_path_keys.add(path_key)

                # Compute path criticality from highest-criticality Bank Asset on the path
                path_crit = 55.0
                prod_hit = False
                missing_sri_hit = False
                for step_nid in path:
                    step_attrs = graph.nodes[step_nid]
                    meta = step_attrs.get("metadata") or {}
                    if step_attrs["node_type"] == GraphNodeType.ASSET.value:
                        crit = float(meta.get("business_criticality", 65.0))
                        path_crit = max(path_crit, crit)
                        if meta.get("environment") == "Production":
                            prod_hit = True
                    elif step_attrs["node_type"] == GraphNodeType.API.value:
                        if meta.get("is_shadow_api"):
                            path_crit = min(100.0, path_crit + 4.0)
                    elif step_attrs["node_type"] == GraphNodeType.THIRD_PARTY.value:
                        for rf in meta.get("risk_factors") or []:
                            if rf.get("code") == "MISSING_SRI_HASH":
                                missing_sri_hit = True

                if missing_sri_hit and prod_hit:
                    path_crit = min(100.0, path_crit + 4.0)

                steps_human = [
                    {
                        "node_id": nid,
                        "node_type": graph.nodes[nid]["node_type"],
                        "label": graph.nodes[nid]["label"],
                    }
                    for nid in path
                ]
                chain_str = " -> ".join(step["label"] for step in steps_human)
                attack_paths.append(
                    {
                        "business_criticality": round(path_crit, 1),
                        "hop_count": max(0, len(path) - 1),
                        "path_summary": chain_str,
                        "steps": steps_human,
                    }
                )

        attack_paths.sort(key=lambda p: (-p["business_criticality"], p["hop_count"]))

        # Build plain-English narrative & concrete remediation playbook
        start_attrs = graph.nodes[start_nid]
        start_meta = start_attrs.get("metadata") or {}
        prod_assets = [
            a["label"]
            for a in impacted_assets
            if (a.get("metadata") or {}).get("environment") == "Production"
        ]
        all_asset_labels = [a["label"] for a in impacted_assets]

        if start_attrs["node_type"] == GraphNodeType.THIRD_PARTY.value:
            tier_label = start_meta.get("tier", "3rd-Party")
            narrative = (
                f"If {tier_label} supplier '{start_attrs['label']}' is compromised (e.g., via "
                f"supply-chain script tampering or CDN hijacking), the blast radius cascades to "
                f"{len(impacted_third_parties)} intermediate vendor(s), {len(impacted_assets)} "
                f"{org.name} asset(s) ({len(prod_assets)} Production: "
                f"{', '.join(prod_assets[:4]) or 'none'}), and {len(impacted_apis)} exposed API(s)."
            )
            remediation_steps = self._build_supply_chain_remediation(
                start_attrs, start_meta, impacted_assets, impacted_third_parties
            )
        else:
            narrative = (
                f"Compromise starting at {start_attrs['node_type']} '{start_attrs['label']}' "
                f"directly impacts {len(impacted_assets) or 1} {org.name} asset(s) and exposes "
                f"{len(impacted_apis)} downstream API endpoint(s) across {len(attack_paths)} "
                f"ranked attack path(s)."
            )
            remediation_steps = [
                f"Isolate or patch '{start_attrs['label']}' immediately and rotate associated session/API tokens.",
                "Enforce Akamai/Cloudflare WAF rules and lock origin servers to edge IP allowlists.",
                "Audit downstream API endpoints for unauthorized access or credential reuse.",
            ]

        return {
            "org_id": org.id,
            "org_name": org.name,
            "simulated_entry_node": {
                "id": start_nid,
                "raw_id": start_attrs["raw_id"],
                "node_type": start_attrs["node_type"],
                "label": start_attrs["label"],
                "risk_score": start_attrs.get("risk_score", 0.0),
                "metadata": start_meta,
            },
            "blast_radius_summary": {
                "total_impacted_nodes": len(blast_nodes) - 1,
                "impacted_third_party_count": len(impacted_third_parties),
                "impacted_asset_count": len(impacted_assets),
                "impacted_production_asset_count": len(prod_assets),
                "impacted_api_count": len(impacted_apis),
                "max_business_criticality": (
                    attack_paths[0]["business_criticality"] if attack_paths else 0.0
                ),
                "impacted_assets": all_asset_labels,
            },
            "blast_radius_nodes": blast_nodes,
            "blast_radius_edges": blast_edges,
            "attack_paths": attack_paths[:20],
            "impact_narrative": narrative,
            "remediation_playbook": remediation_steps,
        }

    @staticmethod
    def _build_supply_chain_remediation(
        start_attrs: Dict[str, Any],
        start_meta: Dict[str, Any],
        impacted_assets: List[Dict[str, Any]],
        impacted_third_parties: List[Dict[str, Any]],
    ) -> List[str]:
        steps: List[str] = []
        prod_hosts = [
            a["label"]
            for a in impacted_assets
            if (a.get("metadata") or {}).get("environment") == "Production"
        ]
        risk_codes = {rf.get("code") for rf in (start_meta.get("risk_factors") or [])}

        if "MISSING_SRI_HASH" in risk_codes or prod_hosts:
            target_str = (
                f"{len(prod_hosts)} Production portal(s) ({', '.join(prod_hosts[:4])})"
                if prod_hosts
                else f"{len(impacted_assets)} impacted asset(s)"
            )
            steps.append(
                f"Pin cryptographic Subresource Integrity (SRI) (`integrity='sha384-...'` + `crossorigin='anonymous'`) "
                f"on external scripts loaded across {target_str}."
            )

        steps.append(
            "Restrict Content-Security-Policy `script-src` and `connect-src` to exact pinned script hashes/nonces "
            "and remove `'unsafe-inline'`, `'unsafe-eval'`, and wildcard hosts."
        )

        if start_meta.get("tier") == VendorTier.FOURTH_PARTY.value and impacted_third_parties:
            via = ", ".join(v["label"] for v in impacted_third_parties[:3])
            steps.append(
                f"Require upstream 3rd-party vendor(s) ({via}) to self-host or version-lock dependencies "
                f"instead of pulling dynamic code from 4th-party '{start_meta.get('domain')}'."
            )
        else:
            steps.append(
                f"Self-host static vendor JS bundles from '{start_meta.get('domain')}' behind the bank's own "
                f"Akamai/CloudFront CDN and enable CSP violation reporting (`report-uri`)."
            )

        return steps
