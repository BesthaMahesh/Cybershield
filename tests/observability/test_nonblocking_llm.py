import asyncio
import os
import time
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.future import select

from backend.app.core.database import AsyncSessionLocal
from backend.app.main import app
from backend.app.models.audit import LLMCall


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
async def test_slow_llm_call_does_not_block_concurrent_dashboard_requests(monkeypatch):
    from backend.app.core import llm as llm_mod

    monkeypatch.setattr(llm_mod.llm_service, "client", object())
    monkeypatch.setattr(llm_mod.llm_service, "api_key", "test-fake-key-1234567890")
    monkeypatch.setattr(llm_mod.llm_service, "_circuit_open_until", 0.0)
    monkeypatch.setattr(llm_mod.llm_service, "_consecutive_failures", 0)

    def _slow_provider(*args, **kwargs):
        time.sleep(0.55)
        return {
            "content": "Slow grounded AI answer",
            "prompt_tokens": 50,
            "completion_tokens": 20,
            "estimated": False,
        }

    monkeypatch.setattr(llm_mod.llm_service, "_invoke_provider", _slow_provider)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok_a = await _login(ac, "ciso_admin")
        tok_b = await _login(ac, "soc_analyst")
        loop_t0 = time.perf_counter()

        async def _user_a_chat():
            return await ac.post(
                "/api/v1/chat",
                json={"message": "Summarize INC-2026-001"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )

        async def _user_b_dashboard():
            await asyncio.sleep(0.05)
            res = await ac.get(
                "/api/v1/dashboard/summary",
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            return res, time.perf_counter() - loop_t0

        res_a, (res_b, b_elapsed) = await asyncio.gather(_user_a_chat(), _user_b_dashboard())
        assert res_a.status_code == 200
        assert res_b.status_code == 200
        assert b_elapsed < 0.30, (
            f"Dashboard request was blocked by slow AI call! Took {b_elapsed:.3f}s (expected < 0.30s)"
        )


@pytest.mark.anyio
async def test_retry_backoff_does_not_block_concurrent_requests(monkeypatch):
    from backend.app.core import llm as llm_mod

    monkeypatch.setattr(llm_mod.llm_service, "client", object())
    monkeypatch.setattr(llm_mod.llm_service, "api_key", "test-fake-key-1234567890")
    monkeypatch.setattr(llm_mod.llm_service, "_circuit_open_until", 0.0)
    monkeypatch.setattr(llm_mod.llm_service, "_consecutive_failures", 0)
    monkeypatch.setattr(llm_mod.llm_service, "max_retries", 1)
    monkeypatch.setattr(llm_mod.llm_service, "backoff_base", 0.45)

    def _failing_provider(*args, **kwargs):
        raise TimeoutError("Simulated upstream LLM timeout")

    monkeypatch.setattr(llm_mod.llm_service, "_invoke_provider", _failing_provider)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok_a = await _login(ac, "ciso_admin")
        tok_b = await _login(ac, "soc_analyst")
        loop_t0 = time.perf_counter()

        async def _user_a_chat():
            return await ac.post(
                "/api/v1/chat",
                json={"message": "Summarize INC-2026-001"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )

        async def _user_b_dashboard():
            await asyncio.sleep(0.05)
            res = await ac.get(
                "/api/v1/dashboard/summary",
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            return res, time.perf_counter() - loop_t0

        res_a, (res_b, b_elapsed) = await asyncio.gather(_user_a_chat(), _user_b_dashboard())
        assert res_a.status_code == 200
        assert res_b.status_code == 200
        assert b_elapsed < 0.25, (
            f"Dashboard request was blocked by LLM retry backoff sleep! Took {b_elapsed:.3f}s (expected < 0.25s)"
        )


@pytest.mark.anyio
async def test_agents_trigger_uses_nonblocking_llm_and_records_telemetry(monkeypatch):
    from backend.app.core import llm as llm_mod

    monkeypatch.setattr(llm_mod.llm_service, "client", object())
    monkeypatch.setattr(llm_mod.llm_service, "api_key", "test-fake-key-1234567890")
    monkeypatch.setattr(llm_mod.llm_service, "_circuit_open_until", 0.0)
    monkeypatch.setattr(llm_mod.llm_service, "_consecutive_failures", 0)

    def _slow_provider(*args, **kwargs):
        time.sleep(0.45)
        return {
            "content": "Multi-agent scenario synthesis complete.",
            "prompt_tokens": 30,
            "completion_tokens": 12,
            "estimated": False,
        }

    monkeypatch.setattr(llm_mod.llm_service, "_invoke_provider", _slow_provider)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok_a = await _login(ac, "ciso_admin")
        tok_b = await _login(ac, "soc_analyst")
        loop_t0 = time.perf_counter()

        async def _trigger_wf():
            return await ac.post(
                "/api/v1/agents/workflows/trigger",
                json={"scenario_type": "ransomware_lateral_movement", "incident_id": "INC-2026-001"},
                headers={"Authorization": f"Bearer {tok_a}"},
            )

        async def _user_b_health_and_dash():
            await asyncio.sleep(0.05)
            res = await ac.get(
                "/api/v1/dashboard/summary",
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            return res, time.perf_counter() - loop_t0

        res_wf, (res_dash, b_elapsed) = await asyncio.gather(_trigger_wf(), _user_b_health_and_dash())
        assert res_wf.status_code == 200, res_wf.text
        assert res_dash.status_code == 200
        assert b_elapsed < 0.25, (
            f"Dashboard blocked by /agents/workflows/trigger AI call! Took {b_elapsed:.3f}s"
        )

    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(LLMCall)
                .filter(LLMCall.purpose == "workflow_trigger_reasoning")
                .order_by(LLMCall.id.desc())
            )
        ).scalars().all()
        assert len(rows) >= 1, "Expected workflow_trigger_reasoning LLMCall telemetry row"
