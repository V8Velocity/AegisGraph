"""
Lightweight Async Continuous Monitoring Scheduler Hook (Phase 4 — Task 5).

Designed to run either:
  1. In-process via FastAPI lifespan background task (`DRIFT_SCHEDULER_ENABLED=true`), OR
  2. Triggered externally by APScheduler / Celery Beat calling `run_scheduled_monitoring_cycle()`.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Optional

from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.guardrails import ScanMode
from app.db.session import AsyncSessionLocal
from app.models.organization import Organization

logger = logging.getLogger(__name__)


async def run_scheduled_monitoring_cycle(
    *,
    settings: Optional[Settings] = None,
) -> int:
    """Execute one scheduled passive scan + drift diff across all registered organizations."""
    from app.services.discovery.orchestrator import DiscoveryOrchestrator

    cfg = settings or get_settings()
    mode = (
        ScanMode.LIVE_PASSIVE
        if cfg.default_scan_mode == ScanMode.LIVE_PASSIVE.value
        else ScanMode.SNAPSHOT_REPLAY
    )
    completed = 0

    async with AsyncSessionLocal() as session:
        orgs = (await session.execute(select(Organization))).scalars().all()
        orchestrator = DiscoveryOrchestrator(session, settings=cfg)
        for org in orgs:
            try:
                await orchestrator.run_scan(org, mode=mode)
                completed += 1
            except Exception as exc:  # noqa: BLE001
                logger.warning("Scheduled scan skipped for org '%s': %s", org.name, exc)

    return completed


class MonitoringScheduler:
    """Minimal zero-dependency async interval scheduler hook (Celery Beat / APScheduler ready)."""

    def __init__(self, *, settings: Optional[Settings] = None) -> None:
        self.settings = settings or get_settings()
        self._task: Optional[asyncio.Task[None]] = None
        self._stop_event = asyncio.Event()

    async def _loop(self) -> None:
        interval_sec = max(60, self.settings.drift_scheduler_interval_minutes * 60)
        logger.info(
            "AegisGraph continuous monitoring scheduler started (interval=%ds).",
            interval_sec,
        )
        while not self._stop_event.is_set():
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=interval_sec)
            except asyncio.TimeoutError:
                try:
                    count = await run_scheduled_monitoring_cycle(settings=self.settings)
                    logger.info("Scheduled monitoring cycle finished (%d orgs scanned).", count)
                except Exception as exc:  # noqa: BLE001
                    logger.exception("Scheduled monitoring cycle error: %s", exc)

    def start(self) -> None:
        if self.settings.drift_scheduler_enabled and self._task is None:
            self._stop_event.clear()
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._stop_event.set()
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
