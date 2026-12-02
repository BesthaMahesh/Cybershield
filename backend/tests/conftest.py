import os
import asyncio
import pytest
from pathlib import Path

# Force TEST_DATABASE_URL to isolated test database before importing backend modules
TEST_DB_PATH = Path("./test_cybershield.db").resolve()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["ENVIRONMENT"] = "testing"

from backend.app.core.database import engine, Base
from backend.app.data_seed.seed import seed_data

async def _init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await seed_data(force=True)

async def _teardown_db():
    await engine.dispose()

@pytest.fixture(scope="session", autouse=True)
def setup_test_database():
    """Session-scoped synchronous fixture to initialize and seed isolated test DB."""
    asyncio.run(_init_db())
    yield
    asyncio.run(_teardown_db())
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except Exception:
            pass
