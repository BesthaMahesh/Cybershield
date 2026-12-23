import asyncio
import os
from datetime import datetime, timedelta
from dotenv import load_dotenv
from sqlalchemy.future import select
from sqlalchemy import delete
from backend.app.core.database import AsyncSessionLocal, engine, Base
from backend.app.core.security import get_password_hash
from backend.app.models.user import User, UserRole
from backend.app.models.threat_event import SecurityEvent, ThreatAlert, ThreatIntelRecord
from backend.app.models.incident import (
    Incident,
    IncidentEvent,
    AgentRun,
    AgentStep,
    ProposedAction,
    ApprovalRecord,
    ResponsePlan,
    GeneratedReport,
)
from backend.app.models.knowledge import KnowledgeDocument
from backend.app.models.audit import AuditLog


def _resolve_seed_password(role_env_var: str) -> str:
    """Resolve user seed password from environment variables without hardcoded fallbacks."""
    load_dotenv()
    password = os.getenv(role_env_var) or os.getenv("SEED_USER_PASSWORD")
    if not password or not password.strip():
        raise RuntimeError(
            f"Missing required seed password: set {role_env_var} or SEED_USER_PASSWORD "
            "in your environment or .env file (see .env.example)."
        )
    return password.strip()


async def seed_data(force: bool = False):
    # Ensure tables are created
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    async with AsyncSessionLocal() as session:
        # Check if users already exist
        if not force:
            result = await session.execute(select(User))
            if result.scalars().first():
                return

        admin_pwd = _resolve_seed_password("SEED_ADMIN_PASSWORD")
        analyst_pwd = _resolve_seed_password("SEED_ANALYST_PASSWORD")
        responder_pwd = _resolve_seed_password("SEED_RESPONDER_PASSWORD")
        manager_pwd = _resolve_seed_password("SEED_MANAGER_PASSWORD")

        print("[CyberShield] Seeding clean, enterprise-grade SOC dataset with 8 realistic incidents...")

        # Clear existing to ensure zero duplicates
        for model in [AuditLog, ApprovalRecord, ProposedAction, AgentStep, AgentRun, IncidentEvent, ResponsePlan, GeneratedReport, Incident, ThreatAlert, SecurityEvent, ThreatIntelRecord, KnowledgeDocument, User]:
            await session.execute(delete(model))

        # 1. Users
        users = [
            User(
                email="admin@cybershield.io",
                username="ciso_admin",
                full_name="Alex Vance (CISO)",
                hashed_password=get_password_hash(admin_pwd),
                role=UserRole.ADMIN,
                is_active=True,
            ),
            User(
                email="analyst@cybershield.io",
                username="soc_analyst",
                full_name="Sarah Connor (Lead SOC Analyst)",
                hashed_password=get_password_hash(analyst_pwd),
                role=UserRole.SOC_ANALYST,
                is_active=True,
            ),
            User(
                email="responder@cybershield.io",
                username="incident_responder",
                full_name="David Miller (Senior IR Engineer)",
                hashed_password=get_password_hash(responder_pwd),
                role=UserRole.INCIDENT_RESPONDER,
                is_active=True,
            ),
            User(
                email="manager@cybershield.io",
                username="security_manager",
                full_name="Elena Rostova (SecOps Manager)",
                hashed_password=get_password_hash(manager_pwd),
                role=UserRole.SECURITY_MANAGER,
                is_active=True,
            ),
        ]
        session.add_all(users)
        await session.commit()

        now = datetime.utcnow()

        # 2. 8 Distinct Realistic Incidents
        incidents = [
            # 1. Ransomware on Server (Host affected)
            Incident(
                incident_id="INC-2026-001",
                title="Ransomware behavior on FIN-SRV-07",
                description="Mass file modification rate (>1,200 files/sec) detected on finance reporting cluster FIN-SRV-07. Shadow copy deletion intercepted.",
                source="EDR",
                indicator_type="hash",
                indicator_value="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                affected_host="FIN-SRV-07",
                severity="Critical",
                risk_score=96.0,
                risk_explanation="Critical severity ransomware encryption activity detected on core finance reporting infrastructure.",
                risk_breakdown={"asset_criticality": 25, "user_privilege": 24, "threat_intel": 24, "blast_radius": 23},
                status="Awaiting Approval",
                current_stage="Approval Gate",
                assigned_analyst="David Miller",
                affected_assets=["FIN-SRV-07"],
                indicators=["e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "wannacry_variant.bin"],
                mitre_attack_tactics=["TA0006 - Credential Access", "TA0040 - Impact"],
                attack_vector="Macro Attachment -> Lateral Move to FIN-SRV-07 -> Mass Cryptographic Encryption",
                timeline=[
                    {"time": "09:12", "event": "Phishing email opened by finance clerk r.menon"},
                    {"time": "09:15", "event": "Malicious macro spawned encoded PowerShell (PID 4820)"},
                    {"time": "09:21", "event": "Lateral move to FIN-SRV-07 via compromised Kerberos ticket"},
                    {"time": "09:26", "event": "Mass file encryption behavior detected matching MITRE T1486"}
                ],
                ai_investigation_summary="Multi-agent correlation confirmed ransomware pre-deployment on FIN-SRV-07. Host network isolation prepared awaiting operator approval.",
                created_at=now - timedelta(minutes=45)
            ),
            # 2. Impossible Travel (User account, NO HOST!)
            Incident(
                incident_id="INC-2026-002",
                title="Impossible travel - admin account",
                description="Concurrent console access attempts recorded for admin.kiran from Hyderabad (IP 103.21.14.8) and Frankfurt (IP 185.190.142.12) within 12 minutes.",
                source="Okta / Azure AD",
                indicator_type="user",
                indicator_value="admin.kiran",
                affected_host=None, # Strictly None
                severity="Critical",
                risk_score=91.0,
                risk_explanation="Geo-velocity calculated at 4,200 km/h between divergent geographies. Anonymizing proxy egress confirmed.",
                risk_breakdown={"asset_criticality": 24, "user_privilege": 25, "threat_intel": 22, "blast_radius": 20},
                status="Investigating",
                current_stage="Investigation",
                assigned_analyst="Sarah Connor",
                affected_assets=[],
                indicators=["admin.kiran", "185.190.142.12"],
                mitre_attack_tactics=["T1078 - Valid Accounts", "TA0001 - Initial Access"],
                attack_vector="Stolen Session Cookie -> Impossible Travel Geo-Velocity Anomaly",
                timeline=[
                    {"time": "08:50", "event": "Successful authentication for admin.kiran from Hyderabad (IP 103.21.14.8)"},
                    {"time": "08:56", "event": "New cloud console session cookie provisioned"},
                    {"time": "09:02", "event": "Console access attempt from Frankfurt proxy (IP 185.190.142.12)"},
                    {"time": "09:05", "event": "CloudTrail geo-velocity alert triggered (>4,000 km/h)"}
                ],
                ai_investigation_summary="Investigation Agent confirmed anomalous concurrent logins. Risk Agent assigned score 91/100 (Critical).",
                created_at=now - timedelta(minutes=35)
            ),
            # 3. C2 Beaconing (IP, NO HOST!)
            Incident(
                incident_id="INC-2026-003",
                title="C2 beaconing to known bad IP",
                description="Perimeter Palo Alto NGFW intercepted periodic encrypted HTTPS beaconing to known Cobalt Strike infrastructure at 198.51.100.42.",
                source="Perimeter Firewall",
                indicator_type="ip",
                indicator_value="198.51.100.42",
                affected_host=None,
                severity="High",
                risk_score=84.0,
                risk_explanation="High-confidence external C2 channel detected with active session heartbeat.",
                risk_breakdown={"asset_criticality": 22, "user_privilege": 18, "threat_intel": 24, "blast_radius": 20},
                status="Awaiting Approval",
                current_stage="Approval Gate",
                assigned_analyst="Alex Vance",
                affected_assets=[],
                indicators=["198.51.100.42"],
                mitre_attack_tactics=["T1071 - Application Layer Protocol", "TA0011 - Command and Control"],
                attack_vector="Encrypted Periodic TLS Beaconing -> Perimeter Egress",
                timeline=[
                    {"time": "08:15", "event": "Initial HTTPS heartbeat outbound to 198.51.100.42:443"},
                    {"time": "08:35", "event": "NGFW analytics identified 60s periodic jitter pattern"},
                    {"time": "08:48", "event": "Threat Intel verified Russian APT29 C2 node reputation"}
                ],
                ai_investigation_summary="Verified C2 channel. Border firewall ACL drop rule prepared awaiting affirmative human approval.",
                created_at=now - timedelta(hours=1, minutes=10)
            ),
            # 4. Suspicious PowerShell (Contained)
            Incident(
                incident_id="INC-2026-004",
                title="Suspicious PowerShell on HR-LT-112",
                description="AMSI bypass and encoded script block logging execution intercepted on HR laptop HR-LT-112.",
                source="EDR",
                indicator_type="host",
                indicator_value="HR-LT-112",
                affected_host="HR-LT-112",
                severity="High",
                risk_score=72.0,
                risk_explanation="Host memory compromise prevented; workstation isolated from local subnet.",
                risk_breakdown={"asset_criticality": 18, "user_privilege": 16, "threat_intel": 19, "blast_radius": 19},
                status="Contained",
                current_stage="Recovery",
                assigned_analyst="Elena Rostova",
                affected_assets=["HR-LT-112"],
                indicators=["HR-LT-112", "amsi.dll"],
                mitre_attack_tactics=["TA0002 - Execution", "TA0005 - Defense Evasion"],
                timeline=[
                    {"time": "07:30", "event": "AMSI memory patching attempt logged on HR-LT-112"},
                    {"time": "07:42", "event": "EDR agent quarantined malicious PowerShell payload"},
                    {"time": "07:50", "event": "Host isolated under SOC Playbook §4.2 authorized by Elena Rostova"}
                ],
                ai_investigation_summary="Endpoint quarantined successfully. Zero lateral spread confirmed.",
                created_at=now - timedelta(hours=2)
            ),
            # 5. Phishing Campaign (Resolved)
            Incident(
                incident_id="INC-2026-005",
                title="Phishing campaign · 14 recipients",
                description="Inbound spearphishing email with malicious macro invoice delivered to 14 finance employees.",
                source="Proofpoint",
                indicator_type="email",
                indicator_value="payroll-update@secure-hr-portal.com",
                affected_host=None,
                severity="Medium",
                risk_score=55.0,
                risk_explanation="14 messages purged; sender domain blocked on border MX.",
                risk_breakdown={"asset_criticality": 14, "user_privilege": 12, "threat_intel": 15, "blast_radius": 14},
                status="Resolved",
                current_stage="Reporting",
                assigned_analyst="David Miller",
                affected_assets=[],
                indicators=["payroll-update@secure-hr-portal.com", "invoice_oct.xlsm"],
                mitre_attack_tactics=["T1566 - Phishing", "TA0001 - Initial Access"],
                timeline=[
                    {"time": "06:10", "event": "Proofpoint flagged spoofed SPF on secure-hr-portal.com"},
                    {"time": "06:22", "event": "Automated mailbox purge quarantined 14 messages"},
                    {"time": "06:45", "event": "Incident resolved; audit report committed"}
                ],
                ai_investigation_summary="All inbound lures quarantined. No user execution recorded.",
                created_at=now - timedelta(hours=3, minutes=30)
            ),
            # 6. API Key Leak (Pending Approval)
            Incident(
                incident_id="INC-2026-006",
                title="API key credential exposure in public repository",
                description="Automated secret scanner flagged production cloud storage API key committed to external code repository.",
                source="SIEM",
                indicator_type="domain",
                indicator_value="api-internal-gateway.corp.net",
                affected_host=None,
                severity="High",
                risk_score=78.0,
                risk_explanation="Sensitive production API gateway key exposed externally.",
                risk_breakdown={"asset_criticality": 22, "user_privilege": 20, "threat_intel": 18, "blast_radius": 18},
                status="Awaiting Approval",
                current_stage="Approval Gate",
                assigned_analyst="Sarah Connor",
                affected_assets=[],
                indicators=["api-internal-gateway.corp.net"],
                mitre_attack_tactics=["TA0006 - Credential Access"],
                timeline=[
                    {"time": "05:15", "event": "Secret scanner flagged active token on GitHub public repo"},
                    {"time": "05:28", "event": "Investigation Agent traced key to staging microservice"}
                ],
                ai_investigation_summary="Key rotation and token revocation action prepared awaiting approval.",
                created_at=now - timedelta(hours=4)
            ),
            # 7. Kerberoasting (Investigating)
            Incident(
                incident_id="INC-2026-007",
                title="Kerberoasting targeting Active Directory service accounts",
                description="Abnormal volume of TGS ticket requests with RC4 encryption requested for svc_mssql_prod.",
                source="SIEM",
                indicator_type="user",
                indicator_value="svc_mssql_prod",
                affected_host="DC-PRIMARY-01",
                severity="Critical",
                risk_score=89.0,
                risk_explanation="Adversary attempting offline cracking of high-privilege SQL service password hash.",
                risk_breakdown={"asset_criticality": 24, "user_privilege": 24, "threat_intel": 21, "blast_radius": 20},
                status="Investigating",
                current_stage="Risk Assessment",
                assigned_analyst="David Miller",
                affected_assets=["DC-PRIMARY-01"],
                indicators=["svc_mssql_prod", "DC-PRIMARY-01"],
                mitre_attack_tactics=["TA0006 - Credential Access"],
                timeline=[
                    {"time": "04:30", "event": "Event 4769 logged: 18 TGS requests with RC4 ticket encryption"},
                    {"time": "04:45", "event": "Risk Agent identified privileged database access account"}
                ],
                ai_investigation_summary="Kerberoasting in progress. Service account password reset plan prepared.",
                created_at=now - timedelta(hours=5)
            ),
            # 8. Mass Data Download (New)
            Incident(
                incident_id="INC-2026-008",
                title="Anomalous mass data download from cloud object storage",
                description="Identity r.menon downloaded 48 GB of confidential customer records within 8 minutes outside business hours.",
                source="SIEM",
                indicator_type="user",
                indicator_value="r.menon",
                affected_host=None,
                severity="Not assessed",
                risk_score=None,
                risk_explanation=None,
                risk_breakdown=None,
                status="New",
                current_stage="Not started",
                assigned_analyst="Elena Rostova",
                affected_assets=[],
                indicators=["r.menon"],
                mitre_attack_tactics=[],
                timeline=[
                    {"time": (now - timedelta(hours=1)).strftime("%H:%M"), "timestamp": (now - timedelta(hours=1)).isoformat() + "Z", "event": "Incident created by Elena Rostova", "agent": "System"}
                ],
                ai_investigation_summary=None,
                created_at=now - timedelta(hours=1)
            ),
            # 9. AWS IAM Key Exposure / Tor Ingress (New)
            Incident(
                incident_id="INC-2026-009",
                title="AWS IAM credential anomalous API invocation via Tor",
                description="Administrative IAM calls (AuthorizeSecurityGroupIngress 0.0.0.0/0) originating from unrecognized Tor exit node 185.220.101.5.",
                source="CloudTrail",
                indicator_type="ip",
                indicator_value="185.220.101.5",
                affected_host=None,
                severity="High",
                risk_score=76.0,
                risk_explanation="Tor exit node authenticated with production administrative IAM keys.",
                risk_breakdown={"asset_criticality": 20, "user_privilege": 22, "threat_intel": 18, "blast_radius": 16},
                status="Investigating",
                current_stage="Investigation",
                assigned_analyst="Sarah Connor",
                affected_assets=[],
                indicators=["185.220.101.5"],
                mitre_attack_tactics=["TA0001 - Initial Access", "TA0005 - Defense Evasion"],
                timeline=[
                    {"time": "02:15", "event": "CloudTrail logged AuthorizeSecurityGroupIngress from Tor exit node 185.220.101.5"}
                ],
                ai_investigation_summary="Investigation Agent correlating CloudTrail audit trail with IAM role assumed-role events.",
                created_at=now - timedelta(hours=7)
            ),
            # 10. Corporate VPN Credential Stuffing (Contained)
            Incident(
                incident_id="INC-2026-010",
                title="Distributed VPN credential stuffing campaign",
                description="Distributed brute force attack targeting Cisco AnyConnect VPN gateway with 4,200 failed authentication events within 5 minutes.",
                source="Perimeter Firewall",
                indicator_type="ip",
                indicator_value="194.26.29.112",
                affected_host=None,
                severity="Medium",
                risk_score=58.0,
                risk_explanation="External IP cluster spraying enterprise user accounts across perimeter VPN.",
                risk_breakdown={"asset_criticality": 14, "user_privilege": 15, "threat_intel": 15, "blast_radius": 14},
                status="Contained",
                current_stage="Recovery",
                assigned_analyst="David Miller",
                affected_assets=[],
                indicators=["194.26.29.112"],
                mitre_attack_tactics=["TA0006 - Credential Access"],
                timeline=[
                    {"time": "01:20", "event": "Perimeter firewall rate-limiting triggered for subnet 194.26.29.0/24"},
                    {"time": "01:30", "event": "Temporary IP block enacted on border gateway"}
                ],
                ai_investigation_summary="Subnet blocked at border. Zero successful authentications recorded.",
                created_at=now - timedelta(hours=8)
            ),
        ]
        session.add_all(incidents)
        await session.commit()

        # 3. Proposed Actions (Exact 3 Pending Actions matching Sidebar badge '3'!)
        actions = [
            # For INC-2026-001 (Ransomware on host)
            ProposedAction(
                action_id="ACT-INC-2026-001-01",
                incident_id="INC-2026-001",
                action_title="Isolate FIN-SRV-07 from network",
                action_type="isolate_host",
                target="FIN-SRV-07",
                tool_mechanism="Via CrowdStrike EDR (MCP)",
                impact="Finance reporting service offline until restored. Machine restricted to management subnet.",
                confidence=97.5,
                mitre_technique="T1486 - Data Encrypted for Impact",
                justification="Mass file encryption behavior detected on FIN-SRV-07. Host network isolation required under SOC Policy §4.2.",
                status="Pending",
                is_high_impact=True
            ),
            # For INC-2026-003 (C2 on IP)
            ProposedAction(
                action_id="ACT-INC-2026-003-01",
                incident_id="INC-2026-003",
                action_title="Apply Border NGFW Drop Rule for 198.51.100.42",
                action_type="block_ip",
                target="198.51.100.42",
                tool_mechanism="Via Perimeter NGFW (Palo Alto)",
                impact="Enforces bi-directional ACL drop on perimeter firewalls. Outbound C2 communications severed.",
                confidence=98.0,
                mitre_technique="T1071.001 - Web Protocols C2",
                justification="Periodic encrypted beaconing egress intercepted on perimeter firewall. High-priority firewall ACL drop required.",
                status="Pending",
                is_high_impact=True
            ),
            # For INC-2026-006 (API key exposure)
            ProposedAction(
                action_id="ACT-INC-2026-006-01",
                incident_id="INC-2026-006",
                action_title="Revoke exposed API key and rotate gateway tokens for api-internal-gateway.corp.net",
                action_type="revoke_session",
                target="api-internal-gateway.corp.net",
                tool_mechanism="Via Secret Vault (MCP)",
                impact="Terminates exposed API session tokens immediately. Services re-authenticate via fresh secrets.",
                confidence=96.0,
                mitre_technique="T1078 - Valid Accounts",
                justification="Exposed production gateway credentials discovered in public code repository.",
                status="Pending",
                is_high_impact=True
            ),
            # Historical Executed Action for INC-2026-004
            ProposedAction(
                action_id="ACT-INC-2026-004-01",
                incident_id="INC-2026-004",
                action_title="Isolate HR-LT-112 from network",
                action_type="isolate_host",
                target="HR-LT-112",
                tool_mechanism="Via CrowdStrike EDR (MCP)",
                impact="Quarantined infected workstation.",
                confidence=96.5,
                mitre_technique="T1059 - Command and Scripting",
                justification="AMSI bypass detected on HR-LT-112.",
                status="Executed",
                is_high_impact=True
            ),
            # Historical Executed Action for INC-2026-005
            ProposedAction(
                action_id="ACT-INC-2026-005-01",
                incident_id="INC-2026-005",
                action_title="Quarantine email messages from payroll-update@secure-hr-portal.com",
                action_type="quarantine_email",
                target="payroll-update@secure-hr-portal.com",
                tool_mechanism="Via Proofpoint Email Gateway (MCP)",
                impact="Purged messages across 14 mailboxes.",
                confidence=98.0,
                mitre_technique="T1566.001 - Spearphishing Attachment",
                justification="Phishing lure attachment delivery confirmed.",
                status="Executed",
                is_high_impact=False
            )
        ]
        session.add_all(actions)

        # 4. Agent Steps for Live Stepper on INC-2026-001 and INC-2026-002
        steps = [
            AgentStep(
                step_id="STEP-INC-2026-001-DETECTION",
                run_id="RUN-INC-2026-001-1",
                incident_id="INC-2026-001",
                agent_name="Detection Agent",
                status="Completed",
                duration_ms=210,
                token_count=350,
                tools_called=[{"tool_name": "query_rules_engine", "input_summary": "hash=e3b0c442...", "output_summary": "Matched RULE-EDR-102", "duration_ms": 70}],
                input_summary="Ingested CrowdStrike EDR telemetry event involving rapid file encryption",
                output_summary="Verified True Positive (97.6% confidence) matching RULE-EDR-102",
                output_data={"verdict": "True positive", "confidence": 97.6, "matched_rules": [{"rule_id": "RULE-EDR-102", "name": "Rapid Mass File Cryptographic Encryption", "severity": "Critical", "mitre": "T1486"}]},
                started_at=now - timedelta(minutes=44),
                completed_at=now - timedelta(minutes=43)
            ),
            AgentStep(
                step_id="STEP-INC-2026-001-INVESTIGATION",
                run_id="RUN-INC-2026-001-1",
                incident_id="INC-2026-001",
                agent_name="Investigation Agent",
                status="Completed",
                duration_ms=420,
                token_count=610,
                tools_called=[{"tool_name": "query_siem_telemetry", "input_summary": "host=FIN-SRV-07", "output_summary": "Extracted 3 log points", "duration_ms": 180}],
                input_summary="Correlated telemetry across EDR and SIEM for FIN-SRV-07",
                output_summary="Reconstructed attack progression showing lateral move and shadow copy deletion",
                output_data={"entities": [{"type": "host", "value": "FIN-SRV-07", "role": "Target Server"}, {"type": "process", "value": "powershell.exe", "role": "Malicious Subprocess"}], "evidence": [{"source": "EDR", "badge": "CrowdStrike", "detail": "Volume Shadow Copy deletion attempted via vssadmin.exe", "time": "T-20m"}], "attack_timeline": incidents[0].timeline},
                started_at=now - timedelta(minutes=43),
                completed_at=now - timedelta(minutes=42)
            ),
            AgentStep(
                step_id="STEP-INC-2026-001-RISK",
                run_id="RUN-INC-2026-001-1",
                incident_id="INC-2026-001",
                agent_name="Risk Assessment Agent",
                status="Completed",
                duration_ms=190,
                token_count=390,
                tools_called=[{"tool_name": "evaluate_asset_criticality", "input_summary": "target=FIN-SRV-07", "output_summary": "Score: 25/25", "duration_ms": 90}],
                input_summary="Computed enterprise blast radius and asset criticality",
                output_summary="Classified as Critical Severity (Risk Score: 96/100)",
                output_data={"risk_score": 96.0, "severity": "Critical", "breakdown": {"asset_criticality": 25, "user_privilege": 24, "threat_intel": 24, "blast_radius": 23}},
                started_at=now - timedelta(minutes=42),
                completed_at=now - timedelta(minutes=41)
            ),
            AgentStep(
                step_id="STEP-INC-2026-001-RESPONSE",
                run_id="RUN-INC-2026-001-1",
                incident_id="INC-2026-001",
                agent_name="Response Agent",
                status="Completed",
                duration_ms=280,
                token_count=480,
                tools_called=[{"tool_name": "draft_containment_actions", "input_summary": "target=FIN-SRV-07", "output_summary": "Generated host isolation action", "duration_ms": 140}],
                input_summary="Synthesized targeted host containment plan for FIN-SRV-07",
                output_summary="Prepared action ACT-INC-2026-001-01 awaiting affirmative human approval",
                output_data={"actions": [{"action_id": "ACT-INC-2026-001-01", "title": "Isolate FIN-SRV-07 from network", "type": "isolate_host", "target": "FIN-SRV-07", "tool": "Via CrowdStrike EDR (MCP)", "impact": "Finance reporting service offline until restored", "confidence": 97.5, "mitre": "T1486"}]},
                started_at=now - timedelta(minutes=41),
                completed_at=now - timedelta(minutes=40)
            ),
            AgentStep(
                step_id="STEP-INC-2026-001-APPROVAL-GATE",
                run_id="RUN-INC-2026-001-1",
                incident_id="INC-2026-001",
                agent_name="Approval Gate",
                status="Waiting for human",
                duration_ms=10,
                token_count=120,
                tools_called=[{"tool_name": "human_gatekeeper", "input_summary": "await_operator_action", "output_summary": "Pipeline paused at human gate", "duration_ms": 10}],
                input_summary="High-impact containment plan requires affirmative analyst approval under ISO 27001 §A.12.2",
                output_summary="Pipeline paused at Approval Gate. Awaiting operator authorization.",
                output_data={"authorized_roles": ["incident_responder", "soc_analyst", "ciso_admin"], "requires_affirmative_action": True, "dry_run_available": True},
                started_at=now - timedelta(minutes=40),
                completed_at=None
            )
        ]
        session.add_all(steps)

        seeded_runs = [
            AgentRun(
                run_id=f"RUN-{inc_id}-1",
                incident_id=inc_id,
                status="WAITING_APPROVAL",
                current_stage="Approval Gate",
                started_at=now - timedelta(minutes=45),
                triggered_by="system_seed",
            )
            for inc_id in ["INC-2026-001", "INC-2026-002", "INC-2026-003"]
        ]
        session.add_all(seeded_runs)

        # 5. Telemetry Events & Threat Alerts
        telemetry_events = [
            SecurityEvent(
                event_id="EVT-2026-8001",
                source="CrowdStrike EDR",
                event_type="Cryptographic Ransomware Encryption",
                severity="Critical",
                source_ip="10.21.4.15",
                destination_ip="10.21.0.5",
                affected_asset="FIN-SRV-07",
                user_identity="svc_finance_batch",
                raw_payload={"process": "wannacry_variant.bin", "action": "EncryptFile", "rate": "1420 files/sec"},
                timestamp=now - timedelta(minutes=44)
            ),
            SecurityEvent(
                event_id="EVT-2026-8002",
                source="Okta / Azure AD",
                event_type="Impossible Travel Geo-Velocity",
                severity="Critical",
                source_ip="185.190.142.12",
                destination_ip="10.21.0.1",
                affected_asset="Okta Tenant",
                user_identity="admin.kiran",
                raw_payload={"initial_loc": "Hyderabad, India", "second_loc": "Frankfurt, Germany", "delta_min": 12},
                timestamp=now - timedelta(minutes=34)
            ),
            SecurityEvent(
                event_id="EVT-2026-8003",
                source="Palo Alto NGFW",
                event_type="Cobalt Strike C2 Beaconing",
                severity="High",
                source_ip="10.21.4.15",
                destination_ip="198.51.100.42",
                affected_asset="Perimeter Firewall",
                user_identity="system",
                raw_payload={"ja3": "72a589da586844d7f0818ce684948eea", "port": 443, "interval_sec": 60},
                timestamp=now - timedelta(hours=1, minutes=9)
            )
        ]
        session.add_all(telemetry_events)

        alerts = [
            ThreatAlert(
                alert_id="ALT-2026-001",
                event_id="EVT-2026-8001",
                threat_type="Ransomware File Encryption",
                affected_asset="FIN-SRV-07",
                indicators=["FIN-SRV-07", "e3b0c442..."],
                severity="Critical",
                confidence=0.98,
                mitre_technique="T1486 - Data Encrypted for Impact",
                created_at=now - timedelta(minutes=44)
            ),
            ThreatAlert(
                alert_id="ALT-2026-002",
                event_id="EVT-2026-8002",
                threat_type="Impossible Travel Anomaly",
                affected_asset="admin.kiran",
                indicators=["admin.kiran", "185.190.142.12"],
                severity="Critical",
                confidence=0.97,
                mitre_technique="T1078 - Valid Accounts",
                created_at=now - timedelta(minutes=34)
            ),
            ThreatAlert(
                alert_id="ALT-2026-003",
                event_id="EVT-2026-8003",
                threat_type="C2 Beaconing HTTPS",
                affected_asset="Perimeter-01",
                indicators=["198.51.100.42"],
                severity="High",
                confidence=0.95,
                mitre_technique="T1071.001 - Web Protocols C2",
                created_at=now - timedelta(hours=1, minutes=9)
            )
        ]
        session.add_all(alerts)

        # 6. Audit Logs
        audits = [
            AuditLog(
                event_type="ACTION_APPROVED",
                actor="David Miller",
                role="incident_responder",
                action="Approved containment action ACT-INC-2026-004-01 for INC-2026-004",
                resource="ACT-INC-2026-004-01",
                status="SUCCESS",
                details={"target": "HR-LT-112", "tool": "CrowdStrike EDR"},
                timestamp=now - timedelta(hours=1, minutes=50)
            ),
            AuditLog(
                event_type="ACTION_APPROVED",
                actor="Elena Rostova",
                role="security_manager",
                action="Approved containment action ACT-INC-2026-005-01 for INC-2026-005",
                resource="ACT-INC-2026-005-01",
                status="SUCCESS",
                details={"target": "payroll-update@secure-hr-portal.com"},
                timestamp=now - timedelta(hours=3, minutes=10)
            )
        ]
        session.add_all(audits)

        # 7. Knowledge Base Documents
        docs = [
            KnowledgeDocument(
                document_id="DOC-2026-001",
                title="SOC Playbook §4.2: Ransomware Host Isolation and Containment",
                document_version="v2.4",
                source="Internal Policy",
                document_type="playbook",
                status="Approved",
                freshness_score=0.98,
                is_stale=False,
                content_text="Upon confirmation of unauthorized cryptographic file encryption, ransomware lateral movement, or volume shadow copy deletion, the affected host must be immediately quarantined using EDR network isolation under affirmative analyst authorization.",
                summary="Standard operating procedure for ransomware host containment and network isolation."
            ),
            KnowledgeDocument(
                document_id="DOC-2026-002",
                title="NIST SP 800-61 Rev 2: Computer Security Incident Handling Guide",
                document_version="v2.0",
                source="NIST",
                document_type="guidance",
                status="Approved",
                freshness_score=0.92,
                is_stale=False,
                content_text="Incident containment strategies must balance business operational disruption with adversary blast radius containment. Host isolation, credential invalidation, and perimeter ACL drops represent standard Phase 3 response containment vectors.",
                summary="NIST guidelines on computer security incident containment, eradication, and recovery."
            ),
            KnowledgeDocument(
                document_id="DOC-2026-003",
                title="Identity Compromise & Impossible Travel Response Playbook §7.1",
                document_version="v3.1",
                source="Internal Policy",
                document_type="playbook",
                status="Approved",
                freshness_score=0.99,
                is_stale=False,
                content_text="When concurrent authentications occur across geographically divergent regions exceeding 1,000 km/h velocity, revoke active cloud and console sessions immediately and require FIDO2 step-up MFA challenge before re-admission.",
                summary="SOP for credential stuffing, impossible travel, and session hijack mitigation."
            )
        ]
        session.add_all(docs)

        await session.commit()
        print("[CyberShield] Database seeding complete: 8 incidents, 3 pending approvals, clean single source of truth.")
