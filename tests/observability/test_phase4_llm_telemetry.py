import os
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.future import select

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
async def test_p4_llm_calls_table_records_usage_and_cost(monkeypatch):
    from backend.app.models.audit import LLMCall  # Must exist in Phase 4
    from backend.app.core import llm as llm_mod

    monkeypatch.setattr(llm_mod.llm_service, "client", object())
    monkeypatch.setattr(llm_mod.llm_service, "api_key", "test-fake-key-1234567890")
    monkeypatch.setattr(llm_mod.llm_service, "_circuit_open_until", 0.0)
    monkeypatch.setattr(llm_mod.llm_service, "_consecutive_failures", 0)
    monkeypatch.setattr(
        llm_mod.llm_service,
        "_invoke_provider",
        lambda *args, **kwargs: {
            "content": "Grounded analysis reply",
            "prompt_tokens": 123,
            "completion_tokens": 45,
            "estimated": False,
        },
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok = await _login(ac, "ciso_admin")
        res = await ac.post(
            "/api/v1/chat",
            json={"message": "Summarize INC-2026-001"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res.status_code == 200, res.text
        chat_data = res.json()
        assert chat_data.get("confidence") != 0.96, "Chat must not return hardcoded 0.96 confidence"
        assert chat_data.get("llm_mode") == "live"

        st = await ac.get("/api/v1/chat/status", headers={"Authorization": f"Bearer {tok}"})
        assert st.status_code == 200
        assert st.json().get("mode") == "live"

    async with AsyncSessionLocal() as db:
        rows = (await db.execute(select(LLMCall).order_by(LLMCall.id.desc()))).scalars().all()
        assert len(rows) >= 1, "No LLMCall telemetry persisted"
        rec = rows[0]
        assert rec.prompt_tokens == 123
        assert rec.completion_tokens == 45
        assert rec.total_tokens == 168
        assert rec.status == "ok"
        assert rec.cost_usd >= 0
        assert len(rec.prompt_hash or "") == 64
        assert rec.request_id


@pytest.mark.anyio
async def test_p4_missing_provider_usage_estimates_tokens_and_failing_shows_degraded(monkeypatch):
    from backend.app.models.audit import LLMCall
    from backend.app.core import llm as llm_mod

    monkeypatch.setattr(llm_mod.llm_service, "client", object())
    monkeypatch.setattr(llm_mod.llm_service, "api_key", "test-fake-key-1234567890")
    monkeypatch.setattr(llm_mod.llm_service, "_circuit_open_until", 0.0)
    monkeypatch.setattr(llm_mod.llm_service, "_consecutive_failures", 0)
    monkeypatch.setattr(
        llm_mod.llm_service,
        "_invoke_provider",
        lambda *args, **kwargs: {
            "content": "Response without provider usage counters",
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "estimated": True,
        },
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok = await _login(ac, "ciso_admin")
        res = await ac.post(
            "/api/v1/chat",
            json={"message": "What does our playbook say about credential compromise?"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res.status_code == 200

    async with AsyncSessionLocal() as db:
        latest = (await db.execute(select(LLMCall).order_by(LLMCall.id.desc()).limit(1))).scalars().first()
        assert latest is not None
        assert latest.estimated is True
        assert latest.prompt_tokens > 0 and latest.completion_tokens > 0

    # Now simulate failing provider -> status=error/timeout and degraded chat status
    def _timeout(*args, **kwargs):
        raise TimeoutError("Provider timed out after 15s")

    monkeypatch.setattr(llm_mod.llm_service, "_invoke_provider", _timeout)
    monkeypatch.setattr(llm_mod.llm_service, "backoff_base", 0.01)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tok = await _login(ac, "ciso_admin")
        res = await ac.post(
            "/api/v1/chat",
            json={"message": "Summarize INC-2026-001"},
            headers={"Authorization": f"Bearer {tok}"},
        )
        assert res.status_code == 200
        assert res.json().get("llm_mode") != "live"

        st = await ac.get("/api/v1/chat/status", headers={"Authorization": f"Bearer {tok}"})
        st_json = st.json()
        assert "degraded" in (st_json.get("mode") or "").lower()
        assert st_json.get("last_error_at")

    async with AsyncSessionLocal() as db:
        err_row = (await db.execute(select(LLMCall).order_by(LLMCall.id.desc()).limit(1))).scalars().first()
        assert err_row is not None
        assert err_row.status in {"error", "timeout"}
        assert "TimeoutError" in (err_row.error_type or "")


@pytest.mark.anyio
async def test_p4_otel_genai_spans_emitted(monkeypatch):
    from opentelemetry.sdk.trace.export import SimpleSpanProcessor
    from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
    from backend.app.core import telemetry as tel_mod
    from backend.app.core import llm as llm_mod

    exporter = InMemorySpanExporter()
    tel_mod.tracer_provider.add_span_processor(SimpleSpanProcessor(exporter))

    monkeypatch.setattr(llm_mod.llm_service, "client", object())
    monkeypatch.setattr(llm_mod.llm_service, "api_key", "test-fake-key-1234567890")
    monkeypatch.setattr(llm_mod.llm_service, "_circuit_open_until", 0.0)
    monkeypatch.setattr(llm_mod.llm_service, "_consecutive_failures", 0)
    monkeypatch.setattr(
        llm_mod.llm_service,
        "_invoke_provider",
        lambda *args, **kwargs: {
            "content": "OTel check",
            "prompt_tokens": 21,
            "completion_tokens": 9,
            "estimated": False,
        },
    )

    llm_mod.llm_service.call(purpose="otel_unit_test", prompt="Check telemetry spans")
    spans = exporter.get_finished_spans()
    genai_spans = [s for s in spans if "gen_ai.system" in (s.attributes or {})]
    assert len(genai_spans) >= 1, "Expected OpenTelemetry GenAI span with gen_ai.system"
    attrs = genai_spans[-1].attributes
    assert attrs.get("gen_ai.request.model")
    assert attrs.get("gen_ai.usage.input_tokens") == 21
    assert attrs.get("gen_ai.usage.output_tokens") == 9
