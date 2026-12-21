"""SQLAlchemy ORM models for AegisGraph Phases 1–8."""

from app.models.api_inventory import (
    APIDiscoverySource,
    APIInventory,
    APIProtocol,
    AuthMechanism,
    ExposureLevel,
)
from app.models.asset import Asset, AssetEnvironment, AssetType, NON_PROD_ENVIRONMENTS
from app.models.asset_snapshot import AssetSnapshot
from app.models.dependency_edge import DependencyEdge, EdgeRelationship, GraphNodeType
from app.models.drift_event import DriftEvent, DriftEventType, DriftSeverity
from app.models.operations import (
    AuditLog,
    FindingType,
    OwnerTeam,
    RemediationTicket,
    TicketStatus,
)
from app.models.organization import Organization
from app.models.oss_component import LicenseRisk, OSSComponent, OSSEcosystem
from app.models.scan import Scan, ScanStatus
from app.models.technology import TechCategory, Technology
from app.models.third_party import ThirdParty, VendorCategory, VendorTier
from app.models.threat_intel import (
    SourceReliability,
    ThreatIntelCategory,
    ThreatIntelLead,
    ThreatIntelSeverity,
    VerificationStatus,
)
from app.models.vulnerability import ACTIONABLE_VERDICTS, AIVerdict, Vulnerability

__all__ = [
    "Organization",
    "Scan",
    "ScanStatus",
    "Asset",
    "AssetType",
    "AssetEnvironment",
    "NON_PROD_ENVIRONMENTS",
    "AssetSnapshot",
    "APIInventory",
    "APIProtocol",
    "AuthMechanism",
    "ExposureLevel",
    "APIDiscoverySource",
    "Technology",
    "TechCategory",
    "Vulnerability",
    "AIVerdict",
    "ACTIONABLE_VERDICTS",
    "ThirdParty",
    "VendorCategory",
    "VendorTier",
    "DependencyEdge",
    "EdgeRelationship",
    "GraphNodeType",
    "DriftEvent",
    "DriftEventType",
    "DriftSeverity",
    "ThreatIntelLead",
    "ThreatIntelCategory",
    "ThreatIntelSeverity",
    "VerificationStatus",
    "SourceReliability",
    "OSSComponent",
    "OSSEcosystem",
    "LicenseRisk",
    "RemediationTicket",
    "AuditLog",
    "FindingType",
    "OwnerTeam",
    "TicketStatus",
]
