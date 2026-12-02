import pytest
from httpx import AsyncClient, ASGITransport
from backend.app.main import app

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
async def test_auth_login():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Valid login
        res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "CyberShield2026!"})
        assert res.status_code == 200
        data = res.json()
        assert "access_token" in data
        assert data["user"]["role"] == "soc_analyst"

        # Invalid login
        bad_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "WrongPassword!"})
        assert bad_res.status_code == 401

@pytest.mark.anyio
async def test_dashboard_summary():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "CyberShield2026!"})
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
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "CyberShield2026!"})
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
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "CyberShield2026!"})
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
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": "CyberShield2026!"})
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
