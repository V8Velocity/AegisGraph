"""Aggregated v1 API router (Phases 1–8)."""

from fastapi import APIRouter

from app.api.v1.apis import router as apis_router
from app.api.v1.assets import router as assets_router
from app.api.v1.demo import router as demo_router
from app.api.v1.drift import router as drift_router
from app.api.v1.environments import router as environments_router
from app.api.v1.graph import router as graph_router
from app.api.v1.ops import router as ops_router
from app.api.v1.organizations import router as organizations_router
from app.api.v1.risk import router as risk_router
from app.api.v1.scans import router as scans_router
from app.api.v1.technologies import router as technologies_router
from app.api.v1.threat_intel import router as threat_intel_router
from app.api.v1.vulnerabilities import router as vulnerabilities_router

api_v1_router = APIRouter()
api_v1_router.include_router(organizations_router)
api_v1_router.include_router(scans_router)
api_v1_router.include_router(assets_router)
api_v1_router.include_router(apis_router)
api_v1_router.include_router(environments_router)
api_v1_router.include_router(technologies_router)
api_v1_router.include_router(vulnerabilities_router)
api_v1_router.include_router(graph_router)
api_v1_router.include_router(risk_router)
api_v1_router.include_router(drift_router)
api_v1_router.include_router(threat_intel_router)
api_v1_router.include_router(ops_router)
api_v1_router.include_router(demo_router)
