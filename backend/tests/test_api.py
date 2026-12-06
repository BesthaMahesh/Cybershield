import os
import json
import pytest
from httpx import AsyncClient, ASGITransport
from sqlalchemy.future import select
from backend.app.main import app
from backend.app.core.database import AsyncSessionLocal
from backend.app.core.security import get_password_hash
from backend.app.models.user import User, UserRole

def _test_pwd() -> str:
    return os.environ["SEED_USER_PASSWORD"]

@pytest.fixture
def anyio_backend():
    return 'asyncio'

@pytest.mark.anyio
async def test_health():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.get("/health")
        assert res.status_code == 200
        assert res.json()["status"] == "healthy"

@pytest.mark.anyio
async def test_auth_login_roles_and_security():
    pwd = _test_pwd()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # 1. Valid login works for all 4 seeded roles and contains no demo/MFA data
        for uname, expected_role in [
            ("ciso_admin", "ciso_admin"),
            ("soc_analyst", "soc_analyst"),
            ("incident_responder", "incident_responder"),
            ("security_manager", "security_manager"),
        ]:
            res = await ac.post("/api/v1/auth/login", json={"username": uname, "password": pwd})
            assert res.status_code == 200
            data = res.json()
            assert "access_token" in data
            assert data["user"]["role"] == expected_role
            raw_text = json.dumps(data).lower()
            assert "demo" not in raw_text
            assert "persona" not in raw_text
            assert "123456" not in raw_text
            assert "hashed_password" not in raw_text

        # 2. Wrong password returns 401
        bad_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "WrongPassword!"})
        assert bad_res.status_code == 401
        assert "Invalid username or password" in bad_res.json()["detail"]

        # 3. Lockout after 5 consecutive failed attempts (4 more on top of the 1 above)
        for _ in range(3):
            r = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "WrongPassword!"})
            assert r.status_code == 401
        fifth_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "WrongPassword!"})
        assert fifth_res.status_code == 423
        assert "locked" in fifth_res.json()["detail"].lower()

        # Even with valid password, locked account stays locked
        locked_valid = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": pwd})
        assert locked_valid.status_code == 423

        # 4. Deactivated user returns 403
        async with AsyncSessionLocal() as session:
            q = await session.execute(select(User).filter(User.username == "disabled_operator"))
            disabled = q.scalars().first()
            if not disabled:
                disabled = User(
                    email="disabled@cybershield.io",
                    username="disabled_operator",
                    full_name="Disabled Operator",
                    hashed_password=get_password_hash(pwd),
                    role=UserRole.SOC_ANALYST,
                    is_active=False,
                )
                session.add(disabled)
                await session.commit()

        deact_res = await ac.post("/api/v1/auth/login", json={"username": "disabled_operator", "password": pwd})
        assert deact_res.status_code == 403

        # 5. No MFA endpoint exists
        for mfa_path in ["/api/v1/auth/verify-mfa", "/api/v1/auth/mfa", "/api/v1/auth/mfa/verify"]:
            mfa_res = await ac.post(mfa_path, json={"code": "123456"})
            assert mfa_res.status_code == 404

@pytest.mark.anyio
async def test_auth_login_rate_limit():
    pwd = _test_pwd()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Exhaust 15 requests/min limit
        statuses = []
        for _ in range(16):
            r = await ac.post("/api/v1/auth/login", json={"username": "ciso_admin", "password": pwd})
            statuses.append(r.status_code)
        assert statuses[:15] == [200] * 15
        assert statuses[15] == 429

@pytest.mark.anyio
async def test_dashboard_summary():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": _test_pwd()})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        res = await ac.get("/api/v1/dashboard/summary", headers=headers)
        assert res.status_code == 200
        summary = res.json()
        assert "metrics" in summary
        assert summary["metrics"]["active_incidents"] >= 1
        assert "severity_distribution" in summary
        assert "recent_alerts" in summary

@pytest.mark.anyio
async def test_rag_context_freshness():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": _test_pwd()})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Query active playbook
        res = await ac.post(
            "/api/v1/knowledge/query",
            headers=headers,
            json={"query": "ransomware containment isolation procedure", "min_freshness_score": 0.5}
        )
        assert res.status_code == 200
        rag_data = res.json()
        assert len(rag_data["citations"]) > 0
        top_doc = rag_data["citations"][0]
        assert top_doc["freshness_score"] >= 0.5
        assert top_doc["is_stale"] is False
        assert "stale_warning" in rag_data

@pytest.mark.anyio
async def test_mcp_tool_execution():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": _test_pwd()})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Tool list
        tools_res = await ac.get("/api/v1/mcp/tools", headers=headers)
        assert tools_res.status_code == 200
        assert len(tools_res.json()) >= 6

        # Dry-run containment
        exec_res = await ac.post(
            "/api/v1/mcp/tools/isolate_endpoint/execute",
            headers=headers,
            json={"tool_name": "isolate_endpoint", "arguments": {"hostname": "WKSTN-FIN-042.corp.local"}, "dry_run": True}
        )
        assert exec_res.status_code == 200
        assert exec_res.json()["status"] == "DRY_RUN_SUCCESS"

@pytest.mark.anyio
async def test_model_evaluation_state():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": _test_pwd()})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Check initial evaluation status
        eval_res = await ac.get("/api/v1/evaluation/summary", headers=headers)
        assert eval_res.status_code == 200
        assert eval_res.json()["overall_status"] in ["Not Evaluated", "Evaluated - Meets SOC Target Criteria"]

        # Run benchmark
        run_res = await ac.post("/api/v1/evaluation/run", headers=headers)
        assert run_res.status_code == 200
        assert run_res.json()["threat_detection"]["evaluated"] is True
        assert run_res.json()["rag_retrieval"]["stale_document_retrieval_rate"] == 0.0
