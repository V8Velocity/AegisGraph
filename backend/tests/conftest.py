"""Pytest fixtures for async SQLite database and FastAPI ASGI test client."""

from __future__ import annotations

from typing import AsyncGenerator

import httpx
import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.core.config import Settings, get_settings
from app.db.base import Base
from app.db.session import get_db
from app.main import create_app
import app.models  # noqa: F401


@pytest_asyncio.fixture
async def db_session() -> AsyncGenerator[AsyncSession, None]:
    """Create a fresh isolated in-memory SQLite async database per test."""
    engine = create_async_engine("sqlite+aiosqlite:///:memory:", future=True)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    session_factory = async_sessionmaker(
        bind=engine,
        class_=AsyncSession,
        expire_on_commit=False,
        autoflush=False,
        autocommit=False,
    )
    async with session_factory() as session:
        yield session

    await engine.dispose()


@pytest_asyncio.fixture
async def api_client(db_session: AsyncSession) -> AsyncGenerator[httpx.AsyncClient, None]:
    """Provide an AsyncClient wired to the FastAPI app with overridden test DB & settings."""
    app = create_app()
    test_settings = Settings(
        database_url="sqlite+aiosqlite:///:memory:",
        allowed_targets="demo-bank.sandbox.local,*.demo-bank.sandbox.local,aubank.in,*.aubank.in,aubank.co.in,*.aubank.co.in,example.com,*.example.com",
        enforce_global_allowlist=True,
        block_private_ips=True,
        default_scan_mode="snapshot_replay",
    )

    async def _override_get_db() -> AsyncGenerator[AsyncSession, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = lambda: test_settings

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
