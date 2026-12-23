import os
import pytest
from httpx import ASGITransport, AsyncClient

from backend.app.main import app
from backend.app.models.incident import AgentRun, Incident, ProposedAction
from backend.app.core.database import AsyncSessionLocal


def _seed_password() -> str:
    return os.environ["SEED_USER_PASSWORD"]


_TOKEN_CACHE: dict[str, str] = {}


async def _login_all(ac: AsyncClient) -> dict[str, str]:
    if len(_TOKEN_CACHE) == 4:
        return _TOKEN_CACHE
    for uname in ["soc_analyst", "incident_responder", "security_manager", "ciso_admin"]:
        res = await ac.post(
            "/api/v1/auth/login",
            json={"username": uname, "password": _seed_password()},
        )
        assert res.status_code == 200, res.text
        _TOKEN_CACHE[uname] = res.json()["access_token"]
    return _TOKEN_CACHE


# ---------------------------------------------------------------------------
# Phase 2: Startup route RBAC metadata check (default-deny enforcement)
# ---------------------------------------------------------------------------
def test_p2_startup_rbac_route_scan_enforced():
    from backend.app.core import security as sec_mod

    assert hasattr(sec_mod, "verify_rbac_route_coverage"), (
        "Default-deny startup helper verify_rbac_route_coverage(app) is missing in backend.app.core.security"
    )
    uncovered = sec_mod.verify_rbac_route_coverage(app)
    assert uncovered == [], f"Routes missing explicit require_roles RBAC dependency: {uncovered}"


# ---------------------------------------------------------------------------
# Phase 2: Parametrized (route, role) Matrix Check against docs/RBAC.md
# ---------------------------------------------------------------------------
RBAC_MATRIX_CASES = [
    # Audit log: security_manager & ciso_admin only
    ("GET", "/api/v1/governance/audit-events", None, "soc_analyst", False),
    ("GET", "/api/v1/governance/audit-events", None, "incident_responder", False),
    ("GET", "/api/v1/governance/audit-events", None, "security_manager", True),
    ("GET", "/api/v1/governance/audit-events", None, "ciso_admin", True),
    # Playbook / knowledge upload: security_manager & ciso_admin only
    (
        "POST",
        "/api/v1/knowledge/upload",
        {
            "title": "RBAC Matrix Playbook",
            "document_version": "1.0",
            "source": "Internal",
            "document_type": "playbook",
            "content_text": "Short test playbook content for RBAC validation.",
        },
        "soc_analyst",
        False,
    ),
    (
        "POST",
        "/api/v1/knowledge/upload",
        {
            "title": "RBAC Matrix Playbook",
            "document_version": "1.0",
            "source": "Internal",
            "document_type": "playbook",
            "content_text": "Short test playbook content for RBAC validation.",
        },
        "incident_responder",
        False,
    ),
    (
        "POST",
        "/api/v1/knowledge/upload",
        {
            "title": "RBAC Matrix Playbook",
            "document_version": "1.0",
            "source": "Internal",
            "document_type": "playbook",
            "content_text": "Short test playbook content for RBAC validation.",
        },
        "security_manager",
        True,
    ),
    (
        "POST",
        "/api/v1/knowledge/upload",
        {
            "title": "RBAC Matrix Playbook",
            "document_version": "1.0",
            "source": "Internal",
            "document_type": "playbook",
            "content_text": "Short test playbook content for RBAC validation.",
        },
        "ciso_admin",
        True,
    ),
    # Admin users: ciso_admin only
    ("GET", "/api/v1/admin/users", None, "soc_analyst", False),
    ("GET", "/api/v1/admin/users", None, "incident_responder", False),
    ("GET", "/api/v1/admin/users", None, "security_manager", False),
    ("GET", "/api/v1/admin/users", None, "ciso_admin", True),
    # Integrations: ciso_admin only
    ("GET", "/api/v1/integrations", None, "soc_analyst", False),
    ("GET", "/api/v1/integrations", None, "incident_responder", False),
    ("GET", "/api/v1/integrations", None, "security_manager", False),
    ("GET", "/api/v1/integrations", None, "ciso_admin", True),
    ("POST", "/api/v1/integrations/okta/test", None, "security_manager", False),
    ("POST", "/api/v1/integrations/okta/test", None, "ciso_admin", True),
    # Evaluation run: ciso_admin only
    ("POST", "/api/v1/evaluation/run", None, "soc_analyst", False),
    ("POST", "/api/v1/evaluation/run", None, "incident_responder", False),
    ("POST", "/api/v1/evaluation/run", None, "security_manager", False),
    ("POST", "/api/v1/evaluation/run", None, "ciso_admin", True),
    # Reject action: incident_responder+ (blocked for soc_analyst)
    ("POST", "/api/v1/incidents/INC-MISSING-RBAC/actions/ACT-1/reject", {"reason": "test"}, "soc_analyst", False),
    ("POST", "/api/v1/response/plan/PLAN-MISSING/approve", {"approved": True, "dry_run": False}, "soc_analyst", False),
    # Dashboard / Incidents read: allowed for all SOC roles
    ("GET", "/api/v1/dashboard/summary", None, "soc_analyst", True),
    ("GET", "/api/v1/incidents", None, "soc_analyst", True),
    ("GET", "/api/v1/governance/policies", None, "soc_analyst", True),
]


@pytest.mark.parametrize("method,path,payload,role,allowed", RBAC_MATRIX_CASES)
@pytest.mark.anyio
async def test_p2_rbac_matrix_routes(method: str, path: str, payload, role: str, allowed: bool):
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tokens = await _login_all(ac)
        headers = {"Authorization": f"Bearer {tokens[role]}"}
        res = await ac.request(method, path, json=payload, headers=headers)
        if allowed:
            assert res.status_code != 403, f"Expected {role} allowed on {method} {path}, got 403: {res.text}"
        else:
            assert res.status_code == 403, f"Expected 403 for {role} on {method} {path}, got {res.status_code}: {res.text}"


@pytest.mark.anyio
async def test_p2_approval_blast_radius_per_role():
    async with AsyncSessionLocal() as db:
        for idx, (atype, target) in enumerate(
            [
                ("revoke_session", "user.test"),
                ("isolate_host", "WKSTN-RBAC-01"),
            ],
            start=1,
        ):
            inc_id = f"INC-RBAC-GATE-{idx}"
            act_id = f"ACT-RBAC-GATE-{idx}"
            db.add(
                Incident(
                    incident_id=inc_id,
                    title=f"RBAC blast test {idx}",
                    description="Testing role enforcement",
                    source="SIEM",
                    indicator_type="user" if idx == 1 else "host",
                    indicator_value=target,
                    affected_host=target if idx == 2 else None,
                    severity="High",
                    risk_score=78.0,
                    status="Awaiting Approval",
                    current_stage="Approval Gate",
                    assigned_analyst="ciso_admin",
                )
            )
            db.add(
                ProposedAction(
                    action_id=act_id,
                    incident_id=inc_id,
                    action_title=f"Action {atype}",
                    action_type=atype,
                    target=target,
                    impact="Host offline isolation" if idx == 2 else "User session termination",
                    status="Pending",
                    is_high_impact=True,
                )
            )
            db.add(
                AgentRun(
                    run_id=f"RUN-{inc_id}-1",
                    incident_id=inc_id,
                    status="WAITING_APPROVAL",
                    current_stage="Approval Gate",
                    triggered_by="ciso_admin",
                )
            )
        await db.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        tokens = await _login_all(ac)

        # soc_analyst CANNOT live-approve user-level revoke_session -> 403
        r_soc_user = await ac.post(
            "/api/v1/incidents/INC-RBAC-GATE-1/actions/ACT-RBAC-GATE-1/approve",
            json={"dry_run": False, "reason": "attempt live"},
            headers={"Authorization": f"Bearer {tokens['soc_analyst']}"},
        )
        assert r_soc_user.status_code == 403, f"soc_analyst approved user containment: {r_soc_user.status_code}"

        # soc_analyst CAN dry-run user-level revoke_session -> 200
        r_soc_dry = await ac.post(
            "/api/v1/incidents/INC-RBAC-GATE-1/actions/ACT-RBAC-GATE-1/approve",
            json={"dry_run": True, "reason": "dry run check"},
            headers={"Authorization": f"Bearer {tokens['soc_analyst']}"},
        )
        assert r_soc_dry.status_code == 200, r_soc_dry.text

        # incident_responder CANNOT approve host isolation -> 403
        r_resp_host = await ac.post(
            "/api/v1/incidents/INC-RBAC-GATE-2/actions/ACT-RBAC-GATE-2/approve",
            json={"dry_run": False, "reason": "attempt host iso"},
            headers={"Authorization": f"Bearer {tokens['incident_responder']}"},
        )
        assert r_resp_host.status_code == 403

        # incident_responder CAN approve user-level revoke_session -> 200
        r_resp_user = await ac.post(
            "/api/v1/incidents/INC-RBAC-GATE-1/actions/ACT-RBAC-GATE-1/approve",
            json={"dry_run": False, "reason": "responder containment"},
            headers={"Authorization": f"Bearer {tokens['incident_responder']}"},
        )
        assert r_resp_user.status_code == 200, r_resp_user.text

        # security_manager CAN approve host isolation -> 200
        r_mgr_host = await ac.post(
            "/api/v1/incidents/INC-RBAC-GATE-2/actions/ACT-RBAC-GATE-2/approve",
            json={"dry_run": False, "reason": "manager containment"},
            headers={"Authorization": f"Bearer {tokens['security_manager']}"},
        )
        assert r_mgr_host.status_code == 200, r_mgr_host.text
