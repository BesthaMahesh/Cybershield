import os
import sys
import time
import secrets
import subprocess
import asyncio
from pathlib import Path
import urllib.request
import signal

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

TEST_DB_NAME = "test_e2e_cybershield.db"
TEST_DB_FILE = ROOT_DIR / TEST_DB_NAME

async def seed_test_database(seed_password: str, jwt_secret: str, mcp_secret: str):
    os.environ["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_FILE.as_posix()}"
    os.environ["ENVIRONMENT"] = "testing"
    os.environ["JWT_SECRET"] = jwt_secret
    os.environ["SECRET_KEY"] = jwt_secret
    os.environ["MCP_TOKEN_SECRET"] = mcp_secret
    os.environ["SEED_USER_PASSWORD"] = seed_password
    # Isolate Playwright heuristic fallback / deterministic mode cleanly unless LLM_API_KEY explicitly provided
    os.environ.pop("GROQ_API_KEY", None)
    os.environ.pop("LLM_API_KEY", None)
    from backend.app.data_seed.seed import seed_data
    from backend.app.core.database import engine, Base

    print(f"[E2E Isolation] Creating tables in {TEST_DB_NAME}...")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)
        await conn.run_sync(Base.metadata.create_all)

    print(f"[E2E Isolation] Seeding initial dataset in {TEST_DB_NAME}...")
    await seed_data(force=True)
    await engine.dispose()
    print("[E2E Isolation] Test database prepared.")

def wait_for_url(url: str, timeout_sec: int = 30) -> bool:
    start = time.time()
    while time.time() - start < timeout_sec:
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status in (200, 304):
                    return True
        except Exception:
            time.sleep(0.5)
    return False

def terminate_process(proc):
    if proc and proc.poll() is None:
        try:
            if sys.platform == "win32":
                subprocess.call(["taskkill", "/F", "/T", "/PID", str(proc.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            else:
                proc.terminate()
                proc.wait(timeout=5)
        except Exception:
            pass

def main():
    print("=" * 70)
    print("CYBERSHIELD PLAYWRIGHT E2E SUITE - ISOLATED TEST ENVIRONMENT")
    print("=" * 70)

    # 1. Prepare isolated test database with ephemeral/env test credentials
    e2e_username = os.environ.get("E2E_USERNAME", "incident_responder")
    e2e_password = os.environ.get("E2E_PASSWORD") or os.environ.get("SEED_USER_PASSWORD") or f"E2eTest-{secrets.token_urlsafe(16)}"
    jwt_secret = os.environ.get("JWT_SECRET") or f"e2e-jwt-secret-{secrets.token_hex(24)}"
    mcp_secret = os.environ.get("MCP_TOKEN_SECRET") or f"e2e-mcp-secret-{secrets.token_hex(24)}"
    asyncio.run(seed_test_database(e2e_password, jwt_secret, mcp_secret))

    backend_proc = None
    frontend_proc = None
    backend_log = None
    frontend_log = None

    try:
        # 2. Start test backend on port 8005 (heuristic mode unless E2E_USE_LIVE_LLM=1)
        backend_env = os.environ.copy()
        backend_env["DATABASE_URL"] = f"sqlite+aiosqlite:///{TEST_DB_FILE.as_posix()}"
        backend_env["ENVIRONMENT"] = "testing"
        backend_env["JWT_SECRET"] = jwt_secret
        backend_env["SECRET_KEY"] = jwt_secret
        backend_env["MCP_TOKEN_SECRET"] = mcp_secret
        backend_env["SEED_USER_PASSWORD"] = e2e_password
        if not os.environ.get("E2E_USE_LIVE_LLM"):
            backend_env["LLM_API_KEY"] = ""
            backend_env["GROQ_API_KEY"] = ""

        backend_log = open(ROOT_DIR / "test_e2e_backend.log", "w", encoding="utf-8")
        frontend_log = open(ROOT_DIR / "test_e2e_frontend.log", "w", encoding="utf-8")

        print("[E2E Isolation] Starting test backend server on port 8005...")
        backend_proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "backend.app.main:app", "--host", "127.0.0.1", "--port", "8005"],
            cwd=str(ROOT_DIR),
            env=backend_env,
            stdout=backend_log,
            stderr=subprocess.STDOUT
        )

        if not wait_for_url("http://127.0.0.1:8005/health", timeout_sec=25):
            print("[E2E Isolation] ERROR: Test backend failed to start on port 8005!")
            return 1

        print("[E2E Isolation] Test backend is live and healthy on http://127.0.0.1:8005")

        # 3. Start test frontend on port 5174
        frontend_env = os.environ.copy()
        frontend_env["VITE_PORT"] = "5174"
        frontend_env["VITE_BACKEND_URL"] = "http://127.0.0.1:8005"

        print("[E2E Isolation] Starting test Vite frontend on port 5174...")
        frontend_dir = ROOT_DIR / "frontend"
        npm_cmd = "npm.cmd" if sys.platform == "win32" else "npm"
        frontend_proc = subprocess.Popen(
            [npm_cmd, "run", "dev"],
            cwd=str(frontend_dir),
            env=frontend_env,
            stdout=frontend_log,
            stderr=subprocess.STDOUT
        )

        if not wait_for_url("http://127.0.0.1:5174", timeout_sec=30):
            print("[E2E Isolation] ERROR: Test frontend failed to start on port 5174!")
            return 1

        print("[E2E Isolation] Test frontend is live on http://127.0.0.1:5174")

        # 4. Run Playwright E2E tests against port 5174
        pw_env = os.environ.copy()
        pw_env["PLAYWRIGHT_BASE_URL"] = "http://localhost:5174"
        pw_env["E2E_USERNAME"] = e2e_username
        pw_env["E2E_PASSWORD"] = e2e_password

        print("\n[E2E Isolation] Executing Playwright test suite...")
        npx_cmd = "npx.cmd" if sys.platform == "win32" else "npx"
        res = subprocess.run(
            [npx_cmd, "playwright", "test", "--reporter=list"],
            cwd=str(frontend_dir),
            env=pw_env
        )
        if res.returncode != 0:
            print("\n--- Test Backend Logs ---")
            try:
                backend_log.flush()
                with open(ROOT_DIR / "test_e2e_backend.log", "r", encoding="utf-8", errors="replace") as f:
                    print(f.read()[-3000:])
            except Exception:
                pass
        return res.returncode

    finally:
        print("\n[E2E Isolation] Cleaning up isolated processes and database...")
        terminate_process(backend_proc)
        terminate_process(frontend_proc)
        try:
            backend_log.close()
            frontend_log.close()
        except Exception:
            pass

        # Cleanup DB
        time.sleep(1)
        for ext in ["", "-journal", "-shm", "-wal"]:
            f = ROOT_DIR / f"{TEST_DB_NAME}{ext}"
            if f.exists():
                try:
                    f.unlink()
                except Exception:
                    pass
        print("[E2E Isolation] Cleanup complete. Main demo database remains untouched.")

if __name__ == "__main__":
    sys.exit(main())
