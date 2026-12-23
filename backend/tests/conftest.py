import os
import asyncio
from pathlib import Path
import pytest

TEST_DB_PATH = Path("./test_cybershield.db").resolve()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["ENVIRONMENT"] = "testing"
os.environ["LLM_API_KEY"] = ""
os.environ["GROQ_API_KEY"] = ""
os.environ.setdefault("JWT_SECRET", "backend-unit-test-jwt-secret-key-min-32-chars-77777")
os.environ.setdefault("SECRET_KEY", os.environ["JWT_SECRET"])
os.environ.setdefault("MCP_TOKEN_SECRET", "backend-unit-test-mcp-secret-key-min-32-chars-66666")
if not os.environ.get("SEED_USER_PASSWORD"):
    os.environ["SEED_USER_PASSWORD"] = "BackendTestPwd!2026#Secure"

from backend.app.core.database import engine, Base
from backend.app.core.rate_limit import login_rate_limiter, write_rate_limiter, account_lockout
from backend.app.data_seed.seed import seed_data


async def _init_db():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await seed_data(force=True)


async def _teardown_db():
    await engine.dispose()


@pytest.fixture(autouse=True)
def reset_auth_limiters():
    login_rate_limiter.reset()
    write_rate_limiter.reset()
    account_lockout.clear_all()
    yield
    login_rate_limiter.reset()
    write_rate_limiter.reset()
    account_lockout.clear_all()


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
