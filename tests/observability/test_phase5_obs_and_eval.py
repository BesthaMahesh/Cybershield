import json
import os
from pathlib import Path

import pytest
from httpx import ASGITransport, AsyncClient

from backend.app.core.database import AsyncSessionLocal
from backend.app.main import app


def _seed_password() -> str:
    return os.environ["SEED_USER_PASSWORD"]


async def _login(ac: AsyncClient, username: str = "ciso_admin") -> str:
    res = await ac.post(
        "/api/v1/auth/login",
        json={"username": username, "password": _seed_password()},
    )
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


@pytest.mark.anyio
async def test_p5_observability_no_hardcoded_constants_and_real_traces():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok = await _login(ac, "ciso_admin")
        headers = {"Authorization": f"Bearer {tok}"}

        # Health endpoint uses psutil & real active agent run counts
        h = await ac.get("/api/v1/observability/health", headers=headers)
        assert h.status_code == 200
        hd = h.json()
        assert hd["memory_usage_mb"] != 142.4
        assert hd["cpu_load_pct"] != 3.8
        assert "All 6 Agents Active" not in str(hd.get("langgraph_orchestrator", ""))

        # Traces never contain fake RAG / faiss / bge spans
        tr = await ac.get("/api/v1/observability/traces", headers=headers)
        assert tr.status_code == 200
        raw_traces = json.dumps(tr.json()).lower()
        assert "faiss_cosine_search" not in raw_traces
        assert "bge_rerank" not in raw_traces
        assert "rag-sub-01" not in raw_traces

        # Metrics endpoint returns empty state cleanly when no LLMCalls exist
        m = await ac.get("/api/v1/observability/metrics", headers=headers)
        assert m.status_code == 200
        md = m.json()
        assert md["llm_token_consumption"]["total_tokens_today"] != 161200
        assert md["latencies_ms"]["p50_api_latency"] != 14.2
        assert md["latencies_ms"]["p95_api_latency"] != 48.6
        assert md["latencies_ms"]["p99_api_latency"] != 92.1
        assert md["throughput"]["events_ingested_per_sec"] != 42.8
        assert md["throughput"]["mcp_tools_invoked_today"] != 482


@pytest.mark.anyio
async def test_p5_empty_metrics_when_db_empty():
    from backend.app.models.audit import LLMCall
    from backend.app.models.incident import AgentStep

    # Even if agent steps are wiped, metrics must return 0 / empty state, never fallback constants
    async with AsyncSessionLocal() as db:
        await db.execute(AgentStep.__table__.delete())
        await db.execute(LLMCall.__table__.delete()) if hasattr(LLMCall, "__table__") else None
        await db.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok = await _login(ac, "ciso_admin")
        m = await ac.get("/api/v1/observability/metrics", headers={"Authorization": f"Bearer {tok}"})
        assert m.status_code == 200
        md = m.json()
        assert md["llm_token_consumption"]["total_tokens_today"] == 0
        assert md["empty_state"] is True or md.get("status") == "No data yet"


@pytest.mark.anyio
async def test_p5_evaluation_uses_real_dataset_and_reacts_to_logic_break(monkeypatch):
    from backend.app.models.audit import EvaluationRun

    dataset_path = Path("backend/eval/dataset.jsonl")
    assert dataset_path.exists(), "backend/eval/dataset.jsonl is missing!"
    lines = [ln for ln in dataset_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    assert len(lines) >= 60, f"Expected >= 60 rows in dataset.jsonl, found {len(lines)}"

    async with AsyncSessionLocal() as db:
        await db.execute(EvaluationRun.__table__.delete())
        await db.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok = await _login(ac, "ciso_admin")
        headers = {"Authorization": f"Bearer {tok}"}

        # Before run: Not Evaluated
        s0 = await ac.get("/api/v1/evaluation/summary", headers=headers)
        assert s0.status_code == 200
        assert "Not Evaluated" in s0.json().get("overall_status", "")

        # Run real evaluation
        r1 = await ac.post("/api/v1/evaluation/run", headers=headers)
        assert r1.status_code == 200, r1.text
        d1 = r1.json()
        assert d1.get("dataset_hash")
        assert d1["threat_detection"].get("precision") != 0.942 or d1.get("dataset_size", 0) >= 60
        assert "severity_accuracy" in d1["agent_orchestration"]
        assert "mitre_accuracy" in d1["agent_orchestration"]
        assert "action_correctness" in d1["agent_orchestration"]
        sev_acc_normal = d1["agent_orchestration"]["severity_accuracy"]

        # Deliberately break severity computation in orchestrator -> accuracy must drop
        from backend.app.orchestration import orchestrator as orch_mod

        monkeypatch.setattr(orch_mod, "compute_severity_from_score", lambda score: "Low")
        r2 = await ac.post("/api/v1/evaluation/run", headers=headers)
        assert r2.status_code == 200, r2.text
        sev_acc_broken = r2.json()["agent_orchestration"]["severity_accuracy"]
        assert sev_acc_broken < sev_acc_normal, (
            f"Evaluation ignored broken logic! normal={sev_acc_normal}, broken={sev_acc_broken}"
        )
