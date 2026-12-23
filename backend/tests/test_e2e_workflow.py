import os
import pytest
from httpx import AsyncClient, ASGITransport
from backend.app.main import app
from backend.app.core.database import engine, Base
import backend.app.models

@pytest.fixture
def anyio_backend():
    return 'asyncio'

@pytest.mark.anyio
async def test_complete_end_to_end_scenario():
    """
    Demonstration Scenario (Requirement 10):
    1. Ingest a security event via JSON payload.
    2. Normalize, validate, store, and correlate threat finding.
    3. Query threat intelligence for external C2 indicator.
    4. Trigger multi-agent LangGraph workflow with scenario parameters.
    5. Add analyst investigation note.
    6. Authorize containment action through Human Gatekeeper.
    7. Query Context-Fresh RAG knowledge base.
    8. Synthesize and persist audit-ready compliance report.
    """
    # Ensure tables exist
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        # Step 0: Authenticate as Lead SOC Analyst
        login_res = await ac.post("/api/v1/auth/login", json={"username": "soc_analyst", "password": os.environ["SEED_USER_PASSWORD"]})
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Step 1: Ingest Security Event (Requirement 1)
        sample_event = {
            "source": "CrowdStrike EDR",
            "event_type": "LSASS Memory Injection (Mimikatz Demonstration)",
            "severity": "Critical",
            "source_ip": "10.0.4.15",
            "destination_ip": "198.51.100.42",
            "affected_asset": "WKSTN-FIN-042.corp.local",
            "user_identity": "jdoe_admin",
            "raw_payload": {
                "process_name": "mimikatz.exe",
                "sha256": "8f4e2c8a7b1d9e6f3a2c5b8e9d1a4f7c2b5e8a1d4f7c2b5e8a1d4f7c2b5e8a1d",
                "technique": "T1003.001"
            }
        }
        ingest_res = await ac.post(
            "/api/v1/threats/ingest",
            headers=headers,
            json={"events": sample_event, "auto_correlate": True}
        )
        assert ingest_res.status_code == 200
        ingest_data = ingest_res.json()
        assert ingest_data["status"] == "SUCCESS"
        assert ingest_data["ingested_count"] == 1
        assert len(ingest_data["normalized_events"]) == 1
        assert len(ingest_data["correlated_alerts"]) >= 1
        escalated_inc = ingest_data["escalated_incident_id"] or "INC-2026-001"

        # Step 2: Threat Intelligence Enrichment (Requirement 2)
        intel_res = await ac.post(
            "/api/v1/threat-intel/lookup",
            headers=headers,
            json={"ioc_type": "ip", "ioc_value": "198.51.100.42"}
        )
        assert intel_res.status_code == 200
        intel_data = intel_res.json()
        assert intel_data["ioc_value"] == "198.51.100.42"
        assert intel_data["reputation"] == "MALICIOUS"
        assert "Cobalt Strike" in intel_data["malware_family"]

        # Step 3: Trigger Multi-Agent LangGraph Workflow (Requirement 4)
        wf_res = await ac.post(
            "/api/v1/agents/workflows/trigger",
            headers=headers,
            json={"scenario_type": "ransomware_lateral_movement", "incident_id": escalated_inc}
        )
        assert wf_res.status_code == 200
        wf_data = wf_res.json()
        workflow_id = wf_data["workflow_id"]
        assert "WF-2026-" in workflow_id

        # Step 4: Add Analyst Investigation Note (Requirement 3)
        note_res = await ac.post(
            f"/api/v1/incidents/{escalated_inc}/notes",
            headers=headers,
            json={"note_text": "Analyst verified LSASS dump PID 684. Outbound beacon matches Nobelium Cobalt Strike profile."}
        )
        assert note_res.status_code == 200
        assert note_res.json()["incident_id"] == escalated_inc

        # Step 5: Human Gatekeeper Approval (requires security_manager or ciso_admin)
        mgr_login = await ac.post("/api/v1/auth/login", json={"username": "security_manager", "password": os.environ["SEED_USER_PASSWORD"]})
        mgr_headers = {"Authorization": f"Bearer {mgr_login.json()['access_token']}"}
        approve_res = await ac.post(
            f"/api/v1/agents/workflows/{workflow_id}/approve",
            headers=mgr_headers,
            json={"approved": True, "analyst_comments": "Containment authorized for patient zero WKSTN-FIN-042."}
        )
        assert approve_res.status_code == 200
        assert approve_res.json()["status"] == "SUCCESS"

        # Step 6: Query Context-Fresh RAG (Requirement 5)
        rag_res = await ac.post(
            "/api/v1/knowledge/query",
            headers=headers,
            json={"query": "ransomware host containment", "min_freshness_score": 0.5}
        )
        assert rag_res.status_code == 200
        assert len(rag_res.json()["citations"]) > 0

        # Step 7: Synthesize Audit-Ready Compliance Report (Requirement 6 & 8)
        report_res = await ac.post(
            f"/api/v1/incidents/{escalated_inc}/generate-report",
            headers=headers
        )
        assert report_res.status_code == 200
        report_data = report_res.json()
        assert report_data["incident_id"] == escalated_inc
        assert "REP-2026-" in report_data["report_id"]
        assert len(report_data["verified_evidence"]) > 0
        assert "NIST_CSF_v2" in report_data["compliance_mappings"]

        # Step 8: Verify Reports List (Requirement 8)
        reports_list_res = await ac.get("/api/v1/incidents/reports", headers=headers)
        assert reports_list_res.status_code == 200
        assert any(r["report_id"] == report_data["report_id"] for r in reports_list_res.json())
