"""AegisGraph FastAPI Application Entrypoint (Phase 1)."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator, Dict

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_v1_router
from app.core.config import get_settings
from app.services.monitoring.scheduler import MonitoringScheduler

settings = get_settings()
_scheduler = MonitoringScheduler(settings=settings)

logging.basicConfig(
    level=getattr(logging, settings.log_level.upper(), logging.INFO),
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncGenerator[None, None]:
    """Application startup/shutdown lifecycle hook (includes optional drift scheduler)."""
    _scheduler.start()
    try:
        yield
    finally:
        await _scheduler.stop()


def create_app() -> FastAPI:
    """FastAPI application factory."""
    app = FastAPI(
        title="AegisGraph — External Attack Surface Management API",
        description=(
            "AI-Powered External Attack Surface Management (EASM) & Third-Party "
            "Supply Chain Intelligence Platform for AU Small Finance Bank (Phase 1: "
            "Passive Discovery, Strict Banking Guardrails & Shadow Asset Attribution)."
        ),
        version="0.1.0",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )

    app.include_router(api_v1_router, prefix=settings.api_v1_prefix)

    @app.get("/health", tags=["Health"], summary="Service health check")
    async def health() -> Dict[str, str]:
        return {
            "status": "ok",
            "service": settings.app_name,
            "phase": "6-production-demo-ready",
            "default_scan_mode": settings.default_scan_mode,
        }

    return app


app = create_app()
