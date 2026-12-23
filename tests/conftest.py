import os
import asyncio
import sys
from pathlib import Path
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

TEST_DB_PATH = Path("./test_remediation.db").resolve()
os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_PATH.as_posix()}"
os.environ["ENVIRONMENT"] = "testing"
os.environ["LLM_API_KEY"] = ""
os.environ["GROQ_API_KEY"] = ""
os.environ.setdefault("JWT_SECRET", "test-remediation-jwt-secret-key-min-32-chars-99999")
os.environ.setdefault("SECRET_KEY", os.environ["JWT_SECRET"])
os.environ.setdefault("MCP_TOKEN_SECRET", "test-remediation-mcp-secret-key-min-32-chars-88888")
os.environ.setdefault("SEED_USER_PASSWORD", "RemediationPass!2026#Secure")

from backend.app.core.database import engine, Base
from backend.app.core.rate_limit import login_rate_limiter, write_rate_limiter, account_lockout
from backend.app.data_seed.seed import seed_data


async def _init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)
    await seed_data(force=True)


async def _teardown_db() -> None:
    await engine.dispose()


@pytest.fixture
def anyio_backend():
    return "asyncio"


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
    asyncio.run(_init_db())
    yield
    asyncio.run(_teardown_db())
    if TEST_DB_PATH.exists():
        try:
            TEST_DB_PATH.unlink()
        except Exception:
            pass
