import os
import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy import text
from sqlalchemy.pool import NullPool
from httpx import AsyncClient, ASGITransport
from fastapi.testclient import TestClient

from app.main import app as fastapi_app
from app.core.deps import get_db
from app.models.base import Base
import app.models  # noqa: F401

# Integration tests TRUNCATE every table before each test, so they must never reach a database that holds real
# data. They used to default to localhost:5432/larpdb, which is the Compose stack's own database (port 5432 is
# published): every full `pytest` run wiped the dashboard's incidents, agents and SOC users.
# They now run only against an explicitly named throwaway database whose name contains "test", e.g.
#   LARP_TEST_DATABASE_URL=postgresql+asyncpg://larp:<password>@localhost:5432/larpdb_test pytest tests/integration
# DATABASE_URL is deliberately ignored here: inside the manager container it points at the real database.
from sqlalchemy.engine import make_url

DATABASE_URL = os.getenv("LARP_TEST_DATABASE_URL", "")


def _is_throwaway(url: str) -> bool:
    try:
        name = make_url(url).database or ""
    except Exception:
        return False
    return "test" in name.lower() or name == ":memory:"


if not _is_throwaway(DATABASE_URL):
    # No safe database configured: collect nothing from this folder (no fixture runs, nothing connects).
    collect_ignore_glob = ["test_*.py", "debug_*.py"]
    DATABASE_URL = "sqlite+aiosqlite://"  # placeholder; no test in this folder is collected

test_engine = create_async_engine(
    DATABASE_URL,
    echo=False,
    poolclass=NullPool
)

TestSessionLocal = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False
)


@pytest_asyncio.fixture(scope="session", autouse=True)
async def setup_test_database():
    async with test_engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        try:
            await conn.execute(text("ALTER TABLE risk_score_records ADD COLUMN IF NOT EXISTS smoothed_score FLOAT DEFAULT 0.0;"))
        except Exception:
            pass
    yield


@pytest_asyncio.fixture(autouse=True)
async def clean_database():
    """Clean all tables before each test to guarantee isolated real-database test state."""
    async with TestSessionLocal() as session:
        if "postgresql" in DATABASE_URL:
            table_names = [table.name for table in reversed(Base.metadata.sorted_tables)]
            if table_names:
                tables_str = ", ".join(f'"{name}"' for name in table_names)
                try:
                    await session.execute(text(f"TRUNCATE TABLE {tables_str} CASCADE;"))
                except Exception:
                    await session.rollback()
                    for table in reversed(Base.metadata.sorted_tables):
                        try:
                            await session.execute(table.delete())
                        except Exception:
                            pass
        else:
            for table in reversed(Base.metadata.sorted_tables):
                await session.execute(table.delete())
        await session.commit()


@pytest_asyncio.fixture
async def db_session():
    async with TestSessionLocal() as session:
        yield session


@pytest_asyncio.fixture
def test_app():
    async def _override_get_db():
        async with TestSessionLocal() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    fastapi_app.dependency_overrides[get_db] = _override_get_db
    yield fastapi_app
    fastapi_app.dependency_overrides.clear()


@pytest_asyncio.fixture
async def async_client(test_app):
    transport = ASGITransport(app=test_app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client


@pytest.fixture
def test_client(test_app):
    return TestClient(test_app)