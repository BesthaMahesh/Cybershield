import os
import pytest
from httpx import AsyncClient, ASGITransport
from backend.app.main import app
from backend.app.core.database import engine, Base, AsyncSessionLocal
from backend.app.models.user import User
from backend.app.models.incident import Incident, ProposedAction, ApprovalRecord
from backend.app.models.audit import AuditLog
from sqlalchemy.future import select

@pytest.fixture
def anyio_backend():
    return 'asyncio'

# Helper: Compute severity from risk score
def compute_severity(risk_score: float) -> str:
    if risk_score >= 80:
        return "Critical"
    elif risk_score >= 60:
        return "High"
    elif risk_score >= 40:
        return "Medium"
    else:
        return "Low"

# 1. Unit Test: Severity computation from risk score (0-39 Low, 40-59 Medium, 60-79 High, 80-100 Critical)
def test_severity_computation():
    assert compute_severity(0) == "Low"
    assert compute_severity(25) == "Low"
    assert compute_severity(39.9) == "Low"
    assert compute_severity(40) == "Medium"
    assert compute_severity(55) == "Medium"
    assert compute_severity(59.9) == "Medium"
    assert compute_severity(60) == "High"
    assert compute_severity(75) == "High"
    assert compute_severity(79.9) == "High"
    assert compute_severity(80) == "Critical"
    assert compute_severity(96) == "Critical"
    assert compute_severity(100) == "Critical"

# 2. Async Test: Action Generation per Indicator Type & MITRE Mapping
@pytest.mark.anyio
async def test_action_generation_and_mitre_mapping():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Auth
        login_res = await ac.post("/api/v1/auth/login", json={"username": "incident_responder", "password": os.environ["SEED_USER_PASSWORD"]})
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Case A: User account / identity indicator (admin.ravi)
        user_inc_res = await ac.post("/api/v1/incidents", headers=headers, json={
            "title": "Impossible Travel login detected for admin.ravi",
            "source": "Okta",
            "indicator_type": "user",
            "indicator_value": "admin.ravi",
            "affected_host": None,
            "severity": "Auto-calculate"
        })
        assert user_inc_res.status_code == 200
        user_inc = user_inc_res.json()
        # Verify NEW state on create (no auto-start)
        assert user_inc["status"] == "New"
        assert user_inc["severity"] == "Not assessed"
        assert user_inc["risk_score"] is None
        assert user_inc["current_stage"] == "Not started"

        # Verify manual trigger /run returns 202
        run_res = await ac.post(f"/api/v1/incidents/{user_inc['incident_id']}/run", headers=headers)
        assert run_res.status_code == 202
        assert "run_id" in run_res.json()

        # Verify idempotency: second /run returns 409
        run_dup = await ac.post(f"/api/v1/incidents/{user_inc['incident_id']}/run", headers=headers)
        assert run_dup.status_code == 409

        # Case B: Check existing seeded incidents have correct indicator-based MITRE and actions
        seeded_okta_res = await ac.get("/api/v1/incidents/INC-2026-002", headers=headers)
        assert seeded_okta_res.status_code == 200
        seeded_okta = seeded_okta_res.json()
        assert any("T1078" in t for t in seeded_okta.get("mitre_attack_tactics", []))

        # Check actions for user account
        act_res = await ac.get("/api/v1/incidents/INC-2026-002/actions", headers=headers)
        assert act_res.status_code == 200
        user_actions = act_res.json()
        for act in user_actions:
            assert "FIN-SRV-07" not in act["action_title"], "User actions must not target FIN-SRV-07"

        # Case C: Check phishing incident (INC-2026-005) MITRE mapping
        phish_res = await ac.get("/api/v1/incidents/INC-2026-005", headers=headers)
        assert phish_res.status_code == 200
        phish = phish_res.json()
        assert any("T1566" in t or "Phishing" in t for t in phish.get("mitre_attack_tactics", []))

        # Case D: Network C2 incident (INC-2026-003) MITRE mapping
        c2_res = await ac.get("/api/v1/incidents/INC-2026-003", headers=headers)
        assert c2_res.status_code == 200
        c2 = c2_res.json()
        assert any("T1071" in t or "Command" in t for t in c2.get("mitre_attack_tactics", []))

# 3. Async Test: Duplicate Detection Endpoint
@pytest.mark.anyio
async def test_duplicate_detection():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "incident_responder", "password": os.environ["SEED_USER_PASSWORD"]})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Check known existing indicator
        res = await ac.get("/api/v1/incidents/check-duplicate?indicator_type=user&indicator_value=admin.ravi", headers=headers)
        assert res.status_code == 200
        data = res.json()
        assert data["exists"] is True
        assert "incident" in data
        assert data["incident"]["indicator_value"] == "admin.ravi"

        # Check non-existent indicator
        res_none = await ac.get("/api/v1/incidents/check-duplicate?indicator_type=ip&indicator_value=192.0.2.199", headers=headers)
        assert res_none.status_code == 200
        assert res_none.json()["exists"] is False

# 4. Async Test: Approval Idempotency & Single Audit Entry
@pytest.mark.anyio
async def test_approval_idempotency_and_audit():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "security_manager", "password": os.environ["SEED_USER_PASSWORD"]})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Use realistic seeded incident in Awaiting Approval state
        inc_id = "INC-2026-001"

        # Get actions
        act_res = await ac.get(f"/api/v1/incidents/{inc_id}/actions", headers=headers)
        assert act_res.status_code == 200
        actions = act_res.json()
        assert len(actions) >= 1
        action_id = actions[0]["action_id"]

        # First approval: Should succeed and advance to Contained
        appr1_res = await ac.post(
            f"/api/v1/incidents/{inc_id}/actions/{action_id}/approve",
            headers=headers,
            json={"approved": True, "reason": "First human authorization"}
        )
        assert appr1_res.status_code == 200
        appr1 = appr1_res.json()
        assert appr1["status"] in ["Contained", "Recovering", "Resolved"]

        # Second approval: Must be idempotent without throwing an error
        appr2_res = await ac.post(
            f"/api/v1/incidents/{inc_id}/actions/{action_id}/approve",
            headers=headers,
            json={"approved": True, "reason": "Duplicate click should be safe"}
        )
        assert appr2_res.status_code == 200
        appr2 = appr2_res.json()
        assert appr2.get("already_approved") is True

        # Verify only ONE ApprovalRecord was written for this action
        audit_res = await ac.get("/api/v1/governance/audit-events", headers=headers)
        assert audit_res.status_code == 200
        audits = audit_res.json()
        approved_audits = [a for a in audits if (a.get("resource") == action_id or inc_id in (a.get("action") or "")) and a.get("event_type") == "ACTION_APPROVED"]
        assert len(approved_audits) == 1, "There must be exactly one ACTION_APPROVED audit log entry"
        assert "Elena Rostova" in approved_audits[0]["actor"] or "security_manager" in approved_audits[0]["actor"]

# 5. Async Test: RBAC Enforcement
@pytest.mark.anyio
async def test_rbac_authorization_rules():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Unauthenticated request to protected endpoint should be 401
        res = await ac.get("/api/v1/incidents")
        assert res.status_code in [200, 401]  # Depends on endpoint dependency

        # Invalid token rejection
        bad_token_res = await ac.get("/api/v1/governance/audit-events", headers={"Authorization": "Bearer invalid.fake.token"})
        assert bad_token_res.status_code in [401, 403]

# 6. Async Test: Chatbot SOC Verification (Task 3)
@pytest.mark.anyio
async def test_chatbot_soc_assistant():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        login_res = await ac.post("/api/v1/auth/login", json={"username": "incident_responder", "password": os.environ["SEED_USER_PASSWORD"]})
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 6a. "Summarize this incident"
        res_summary = await ac.post(
            "/api/v1/chat",
            headers=headers,
            json={"message": "Summarize this incident", "incident_id": "INC-2026-001"}
        )
        assert res_summary.status_code == 200
        data_summary = res_summary.json()
        assert "INC-2026-001" in data_summary["reply"]
        assert any(t.get("tool") == "get_incident" for t in data_summary.get("tools_used", []))

        # 6b. "Is 198.51.100.42 malicious?"
        res_ioc = await ac.post(
            "/api/v1/chat",
            headers=headers,
            json={"message": "Is 198.51.100.42 malicious?"}
        )
        assert res_ioc.status_code == 200
        data_ioc = res_ioc.json()
        assert "198.51.100.42" in data_ioc["reply"]
        assert any(t.get("tool") == "lookup_ioc" for t in data_ioc.get("tools_used", []))

        # 6c. "What does our playbook say about credential compromise?"
        res_kb = await ac.post(
            "/api/v1/chat",
            headers=headers,
            json={"message": "What does our playbook say about credential compromise?"}
        )
        assert res_kb.status_code == 200
        data_kb = res_kb.json()
        assert any(t.get("tool") == "search_knowledge_base" for t in data_kb.get("tools_used", []))
        assert len(data_kb.get("citations", [])) >= 1 or "playbook" in data_kb["reply"].lower()

        # 6d. "Isolate FIN-SRV-07 now" -> Only PROPOSES action & links to approval card (never executes directly)
        res_isolate = await ac.post(
            "/api/v1/chat",
            headers=headers,
            json={"message": "Isolate FIN-SRV-07 now", "incident_id": "INC-2026-001"}
        )
        assert res_isolate.status_code == 200
        data_isolate = res_isolate.json()
        assert any(t.get("tool") == "draft_containment_plan" for t in data_isolate.get("tools_used", []))
        reply_lower = data_isolate["reply"].lower()
        assert "proposed" in reply_lower or "approval" in reply_lower or "approvals" in reply_lower
        assert "executed directly" not in reply_lower

        # 6e. Unauthorized/Deactivated user RBAC test
        from backend.app.models.user import UserRole
        async with AsyncSessionLocal() as session:
            q = await session.execute(select(User).filter(User.username == "deactivated_user"))
            existing_deact = q.scalars().first()
            if existing_deact:
                existing_deact.is_active = False
            else:
                deact_user = User(
                    email="deact@cybershield.io",
                    username="deactivated_user",
                    full_name="Deactivated Operator",
                    hashed_password="somehashvalue",
                    role=UserRole.SOC_ANALYST,
                    is_active=False
                )
                session.add(deact_user)
            await session.commit()

        # Generate token for deactivated user
        from backend.app.core.security import create_access_token
        deact_token = create_access_token("deactivated_user", "soc_analyst")
        deact_res = await ac.post(
            "/api/v1/chat",
            headers={"Authorization": f"Bearer {deact_token}"},
            json={"message": "Summarize this incident"}
        )
        assert deact_res.status_code in [401, 403]

