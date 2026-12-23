import inspect
import json
import os
import time
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy.future import select

from backend.app.core.database import AsyncSessionLocal
from backend.app.main import app
from backend.app.models.incident import AgentRun, AgentStep, Incident, ProposedAction
from backend.app.models.threat_event import SecurityEvent, ThreatAlert, ThreatIntelRecord
from backend.app.orchestration import orchestrator as orch_mod


def _seed_password() -> str:
    return os.environ["SEED_USER_PASSWORD"]


async def _login(ac: AsyncClient, username: str) -> str:
    res = await ac.post(
        "/api/v1/auth/login",
        json={"username": username, "password": _seed_password()},
    )
    assert res.status_code == 200, res.text
    return res.json()["access_token"]


def test_p3_no_fake_sleep_in_orchestrator():
    src = inspect.getsource(orch_mod)
    assert "asyncio.sleep" not in src, "Found fake asyncio.sleep() progress delays in orchestrator.py!"


@pytest.mark.anyio
async def test_p3_pipeline_varies_with_mocked_llm_and_enforces_grounding(monkeypatch):
    from backend.app.core import llm as llm_mod

    assert hasattr(llm_mod.llm_service, "call"), "Unified llm_service.call() is missing"

    async with AsyncSessionLocal() as db:
        db.add(
            ThreatIntelRecord(
                ioc_type="ip",
                ioc_value="198.51.100.222",
                reputation="MALICIOUS",
                confidence_score=91,
                threat_actor="TEMP-TEST-ACTOR",
                malware_family="TestBeacon",
                mitre_techniques=["T1071"],
                queried_by="ciso_admin",
            )
        )
        db.add(
            SecurityEvent(
                event_id="EVT-GROUND-001",
                source="Firewall",
                event_type="Outbound C2 Heartbeat",
                severity="High",
                destination_ip="198.51.100.222",
                raw_payload={"port": 4444},
            )
        )
        inc = Incident(
            incident_id="INC-P3-GROUNDED",
            title="C2 Beaconing to 198.51.100.222 on port 4444",
            description="Periodic beacons on port 4444 to 198.51.100.222",
            source="Firewall",
            indicator_type="ip",
            indicator_value="198.51.100.222",
            affected_host=None,
            severity="Not assessed",
            status="New",
            current_stage="Not started",
            assigned_analyst="ciso_admin",
        )
        db.add(inc)
        await db.commit()

    def _mock_call(purpose: str, prompt: str, **kwargs):
        if "detection" in purpose.lower():
            return {
                "content": json.dumps(
                    {
                        "verdict": "Suspicious Activity",
                        "confidence": 87.5,
                        "matched_rules": ["RULE-FW-C2-4444"],
                        "rationale": "Mocked LLM rationale for 198.51.100.222 port 4444",
                    }
                ),
                "mode": "llm",
                "error": None,
                "prompt_tokens": 50,
                "completion_tokens": 30,
            }
        if "investigation" in purpose.lower():
            return {
                "content": json.dumps(
                    {
                        "summary": "Correlated outbound heartbeat to 198.51.100.222.",
                        "cited_evidence_ids": ["EVT-GROUND-001", "EVT-FAKE-999"],
                        "timeline_notes": ["Firewall observed egress on port 4444"],
                    }
                ),
                "mode": "llm",
                "error": None,
                "prompt_tokens": 60,
                "completion_tokens": 40,
            }
        if "risk" in purpose.lower():
            return {
                "content": json.dumps({"rationale": "Deterministic score rationale from mocked LLM"}),
                "mode": "llm",
                "error": None,
                "prompt_tokens": 40,
                "completion_tokens": 20,
            }
        if "response" in purpose.lower():
            return {
                "content": json.dumps(
                    {
                        "proposed_actions": [
                            {
                                "action_type": "block_ip",
                                "target": "198.51.100.222",
                                "title": "Block C2 IP 198.51.100.222 at perimeter",
                                "mitre": "T1071",
                                "justification": "Matched firewall C2 egress telemetry",
                            },
                            {
                                "action_type": "isolate_host",
                                "target": "INVENTED-HOST",
                                "title": "Invalid host action for IP-only incident",
                                "mitre": "T1071",
                                "justification": "Should be rejected by allowlist",
                            },
                        ]
                    }
                ),
                "mode": "llm",
                "error": None,
                "prompt_tokens": 70,
                "completion_tokens": 45,
            }
        return {"content": "{}", "mode": "llm", "error": None, "prompt_tokens": 10, "completion_tokens": 10}

    monkeypatch.setattr(llm_mod.llm_service, "call", _mock_call)

    t0 = time.time()
    res = await orch_mod.orchestrator.execute_pipeline("INC-P3-GROUNDED", session_user="ciso_admin")
    elapsed = time.time() - t0
    assert elapsed < 3.0, f"Pipeline took {elapsed:.1f}s (fake sleep likely still present)"
    assert res["status"] == "Awaiting Approval"

    async with AsyncSessionLocal() as db:
        steps = (
            await db.execute(select(AgentStep).filter(AgentStep.incident_id == "INC-P3-GROUNDED"))
        ).scalars().all()
        step_map = {s.agent_name: s for s in steps}

        det = step_map["Detection Agent"]
        assert det.output_data.get("mode") == "llm"
        assert det.output_data.get("verdict") == "Suspicious Activity"
        assert det.output_data.get("confidence") == 87.5

        inv = step_map["Investigation Agent"]
        assert "EVT-GROUND-001" in inv.output_data.get("cited_evidence_ids", [])
        assert "EVT-FAKE-999" not in inv.output_data.get("cited_evidence_ids", []), (
            "Unsupported fake evidence ID was not stripped!"
        )

        inc = (await db.execute(select(Incident).filter(Incident.incident_id == "INC-P3-GROUNDED"))).scalars().first()
        bd = inc.risk_breakdown
        assert inc.risk_score == sum(bd.values()), "Risk score must equal deterministic breakdown sum"

        acts = (
            await db.execute(select(ProposedAction).filter(ProposedAction.incident_id == "INC-P3-GROUNDED"))
        ).scalars().all()
        action_types = [a.action_type for a in acts]
        assert "block_ip" in action_types
        assert "isolate_host" not in action_types, "Disallowlisted isolate_host for IP-only incident was saved!"


@pytest.mark.anyio
async def test_p3_llm_failure_sets_heuristic_mode_and_error(monkeypatch):
    from backend.app.core import llm as llm_mod

    async with AsyncSessionLocal() as db:
        db.add(
            Incident(
                incident_id="INC-P3-FALLBACK",
                title="Phishing lure from bad@evil-domain.example",
                description="Suspicious attachment report",
                source="Proofpoint",
                indicator_type="email",
                indicator_value="bad@evil-domain.example",
                severity="Not assessed",
                status="New",
                current_stage="Not started",
                assigned_analyst="ciso_admin",
            )
        )
        await db.commit()

    def _raise_call(*args, **kwargs):
        raise RuntimeError("Simulated LLM outage 503")

    monkeypatch.setattr(llm_mod.llm_service, "call", _raise_call)

    await orch_mod.orchestrator.execute_pipeline("INC-P3-FALLBACK", session_user="ciso_admin")

    async with AsyncSessionLocal() as db:
        steps = (
            await db.execute(select(AgentStep).filter(AgentStep.incident_id == "INC-P3-FALLBACK"))
        ).scalars().all()
        det = next(s for s in steps if s.agent_name == "Detection Agent")
        assert det.output_data.get("mode") == "heuristic"
        assert "Simulated LLM outage 503" in (det.output_data.get("error") or "")


@pytest.mark.anyio
async def test_p3_failing_recovery_check_keeps_status_recovering_and_creates_alert(monkeypatch):
    from backend.app.integrations import adapters as adapters_mod

    assert hasattr(adapters_mod.connectors, "verify_state"), "Stateful verify_state() missing on adapter"

    async with AsyncSessionLocal() as db:
        db.add(
            Incident(
                incident_id="INC-P3-RECFAIL",
                title="Compromised Okta Account admin.failcheck",
                description="Impossible travel check",
                source="Okta",
                indicator_type="user",
                indicator_value="admin.failcheck",
                severity="High",
                risk_score=85.0,
                status="Contained",
                current_stage="Recovery",
                assigned_analyst="ciso_admin",
            )
        )
        act = ProposedAction(
            action_id="ACT-P3-RECFAIL-01",
            incident_id="INC-P3-RECFAIL",
            action_title="Revoke user sessions for admin.failcheck",
            action_type="revoke_session",
            target="admin.failcheck",
            status="Executed",
            is_high_impact=True,
        )
        db.add(act)
        run = AgentRun(
            run_id="RUN-INC-P3-RECFAIL-1",
            incident_id="INC-P3-RECFAIL",
            status="RESUMED",
            current_stage="Recovery",
            triggered_by="ciso_admin",
        )
        db.add(run)
        await db.commit()

    # Do NOT apply containment into SimulatedAdapterState (or force check failure)
    monkeypatch.setattr(
        adapters_mod.connectors,
        "verify_state",
        lambda action_type, target: [
            {"check": f"Session invalidation verified for {target}", "status": "FAIL", "latency_ms": 12, "adapter_mode": "Simulated adapter"}
        ],
    )

    async with AsyncSessionLocal() as db:
        inc = (await db.execute(select(Incident).filter(Incident.incident_id == "INC-P3-RECFAIL"))).scalars().first()
        run = (await db.execute(select(AgentRun).filter(AgentRun.incident_id == "INC-P3-RECFAIL"))).scalars().first()
        act = (await db.execute(select(ProposedAction).filter(ProposedAction.action_id == "ACT-P3-RECFAIL-01"))).scalars().first()

        passed = await orch_mod.orchestrator._run_recovery_agent(db, inc, run, act, False, None)
        assert passed is False
        await db.refresh(inc)
        assert inc.status == "Recovering", f"Incident moved to {inc.status} despite failed recovery check!"

        alerts = (
            await db.execute(
                select(ThreatAlert).filter(ThreatAlert.affected_asset == "admin.failcheck")
            )
        ).scalars().all()
        assert len(alerts) >= 1, "Failed recovery check must create an alert!"
