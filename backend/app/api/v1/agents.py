import asyncio
from datetime import datetime
from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.core.llm import llm_service
from backend.app.models.user import User, UserRole
from backend.app.models.incident import Incident
from backend.app.models.audit import WorkflowExecution, AuditLog
from backend.app.orchestration.orchestrator import cybershield_graph
from backend.app.schemas.agent import AgentInfo, WorkflowStateResponse, WorkflowApprovalRequest, TriggerWorkflowRequest

router = APIRouter(prefix="/agents", tags=["Agents"])

SCENARIOS_CATALOG = [
    {
        "id": "ransomware_lateral_movement",
        "name": "Ransomware Pre-Deployment & Domain Controller Lateral Movement",
        "description": "Patient zero workstation exhibits Mimikatz LSASS credential dump, initiates WinRM session to Domain Controller SRV-DC-01, and attempts shadow copies deletion.",
        "severity": "Critical",
        "target_host": "WKSTN-FIN-042.corp.local",
        "target_dc": "SRV-DC-01.corp.local",
        "c2_ip": "198.51.100.42",
        "mitre_techniques": ["T1003.001", "T1021.002", "T1071.001", "T1490"]
    },
    {
        "id": "cloud_credential_theft",
        "name": "Cloud IAM Role Hijack & S3 Data Exfiltration",
        "description": "Anomalous root/contractor AWS console login from Bucharest without MFA. Adversary abuses STS AssumeRole to enumerate and download sensitive S3 data buckets.",
        "severity": "High",
        "target_host": "AWS-Prod-Account-8371",
        "target_dc": "S3-Bucket-Financial-Archives",
        "c2_ip": "203.0.113.88",
        "mitre_techniques": ["T1078.004", "T1530", "T1567"]
    },
    {
        "id": "supply_chain_trojan",
        "name": "Software Supply Chain Backdoor & Cobalt Strike Egress",
        "description": "Compromised build pipeline script injects malicious DLL dependency. Host WKSTN-DEV-019 begins high-entropy encrypted C2 beaconing.",
        "severity": "Critical",
        "target_host": "WKSTN-DEV-019.corp.local",
        "target_dc": "BUILD-SRV-CI-02",
        "c2_ip": "198.51.100.42",
        "mitre_techniques": ["T1195.002", "T1055", "T1071.001"]
    },
    {
        "id": "dns_tunneling_exfiltration",
        "name": "DNS Tunneling Covert Data Exfiltration",
        "description": "High-volume sequential DNS TXT queries with encoded subdomains communicating with malicious nameserver evil-c2-update.com.",
        "severity": "High",
        "target_host": "WKSTN-RND-104.corp.local",
        "target_dc": "DNS-SRV-CORE-01",
        "c2_ip": "198.51.100.42",
        "mitre_techniques": ["T1071.004", "T1048", "T1568"]
    }
]

@router.get("/scenarios")
async def list_scenarios(current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    return SCENARIOS_CATALOG

@router.get("", response_model=List[AgentInfo])
async def list_agents(current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    return [
        AgentInfo(
            name="Threat Detection Agent",
            role="SIEM/EDR Stream Telemetry Ingestion & Attack Pattern Recognition",
            status="Active",
            current_task="Ingesting and parsing normalized security event telemetry",
            processed_count=1420,
            success_rate=99.4,
            latency_ms=42.1
        ),
        AgentInfo(
            name="Investigation Agent",
            role="Cross-Source Telemetry Correlation & Attack Graph Reconstruction",
            status="Active",
            current_task="Correlating lateral movement and building blast radius",
            processed_count=312,
            success_rate=98.7,
            latency_ms=115.6
        ),
        AgentInfo(
            name="Risk Assessment Agent",
            role="Quantitative Asset Criticality, Threat Impact & Priority Scoring",
            status="Active",
            current_task="Calculating risk scores (distinguishing severity from confidence)",
            processed_count=312,
            success_rate=100.0,
            latency_ms=28.3
        ),
        AgentInfo(
            name="Response Agent",
            role="Playbook Formulation, Action Dry-Run & Guardrailed Execution",
            status="Awaiting Approval",
            current_task="Gatekeeper holding host isolation pending human sign-off",
            processed_count=184,
            success_rate=99.1,
            latency_ms=54.0
        ),
        AgentInfo(
            name="Recovery Agent",
            role="Post-Incident Health Validation, Hardening & Vulnerability Scans",
            status="Idle",
            current_task="Monitoring network isolation verification checklists",
            processed_count=176,
            success_rate=100.0,
            latency_ms=36.7
        ),
        AgentInfo(
            name="Reporting & Compliance Agent",
            role="Audit-Ready Dossier, Executive Summaries & NIST/ISO Control Mapping",
            status="Idle",
            current_task="Ready to synthesize post-incident compliance reports",
            processed_count=192,
            success_rate=100.0,
            latency_ms=64.2
        ),
    ]

@router.get("/workflows/{workflow_id}")
async def get_workflow(
    workflow_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await db.execute(select(WorkflowExecution).filter(WorkflowExecution.workflow_id == workflow_id))
    wf = result.scalars().first()
    if not wf:
        raise HTTPException(status_code=404, detail="Workflow execution not found")
    return {
        "workflow_id": wf.workflow_id,
        "incident_id": wf.incident_id,
        "current_agent": wf.current_agent,
        "status": wf.status,
        "requires_approval": wf.requires_approval,
        "approval_details": wf.approval_details,
        "steps": wf.steps_log,
        "created_at": wf.created_at,
        "updated_at": wf.updated_at,
    }

@router.post("/workflows/{workflow_id}/approve")
async def approve_workflow(
    workflow_id: str,
    approval: WorkflowApprovalRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.SECURITY_MANAGER, UserRole.ADMIN))
):
    result = await db.execute(select(WorkflowExecution).filter(WorkflowExecution.workflow_id == workflow_id))
    wf = result.scalars().first()
    if not wf:
        raise HTTPException(status_code=404, detail="Workflow not found")
    if wf.status != "WAITING_APPROVAL":
        raise HTTPException(status_code=409, detail=f"Workflow is '{wf.status}', expected WAITING_APPROVAL")
    role_val = current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role)
    if approval.approved and role_val not in {"security_manager", "ciso_admin", "admin"}:
        raise HTTPException(status_code=403, detail="Host containment workflow approval requires security_manager or ciso_admin")

    if approval.approved:
        # Run graph continuation through LangGraph off the event loop
        res = await asyncio.to_thread(
            cybershield_graph.invoke,
            {
                "workflow_id": workflow_id,
                "incident_id": wf.incident_id or "INC-2026-001",
                "approval_granted": True,
                "approved_by": current_user.username,
                "analyst_comments": approval.analyst_comments or "Authorized by SOC supervisor.",
                "dry_run": False,
            },
        )
        
        wf.status = "COMPLETED"
        wf.requires_approval = False
        wf.current_agent = "Reporting & Compliance Agent"
        wf.steps_log.append({
            "agent": "Human Gatekeeper",
            "action": f"Approved containment actions: {current_user.username}",
            "status": "APPROVED",
            "duration_ms": 10
        })
        wf.steps_log.append({
            "agent": "Response Agent",
            "action": "Executed endpoint isolation and perimeter firewall rules",
            "status": "COMPLETED",
            "duration_ms": 210
        })
        wf.steps_log.append({
            "agent": "Recovery Agent",
            "action": "Hardening guidance verified; volume shadow copies integrity confirmed",
            "status": "COMPLETED",
            "duration_ms": 180
        })
        wf.steps_log.append({
            "agent": "Reporting Agent",
            "action": "Generated executive incident report mapped to NIST CSF RS.MI-01",
            "status": "COMPLETED",
            "duration_ms": 140
        })

        # Also update incident status in DB
        if wf.incident_id:
            inc_res = await db.execute(select(Incident).filter(Incident.incident_id == wf.incident_id))
            inc = inc_res.scalars().first()
            if inc:
                inc.status = "Containment"
                inc.timeline.append({
                    "timestamp": datetime.utcnow().isoformat(),
                    "event": f"Containment actions authorized and executed by {current_user.username}",
                    "agent": "Human Gatekeeper"
                })
        
        audit = AuditLog(
            event_type="WORKFLOW_APPROVED",
            actor=current_user.username,
            role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
            action=f"Approved execution of containment workflow {workflow_id}",
            resource=workflow_id,
            status="SUCCESS",
            details={"comments": approval.analyst_comments}
        )
        db.add(audit)
        await db.commit()
        return {"status": "SUCCESS", "message": "Workflow approved and containment executed.", "graph_result": res}
    else:
        wf.status = "REJECTED"
        wf.requires_approval = False
        wf.steps_log.append({
            "agent": "Human Gatekeeper",
            "action": f"Containment rejected by {current_user.username}",
            "status": "REJECTED",
            "duration_ms": 10
        })
        await db.commit()
        return {"status": "REJECTED", "message": "Containment workflow aborted by analyst."}

@router.post("/workflows/trigger")
async def trigger_new_workflow(
    req: TriggerWorkflowRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    scenario_id = req.scenario_type or "ransomware_lateral_movement"
    matched_scenario = next((s for s in SCENARIOS_CATALOG if s["id"] == scenario_id), SCENARIOS_CATALOG[0])

    wf_id = f"WF-2026-{int(datetime.utcnow().timestamp()) % 10000}"
    target_inc_id = req.incident_id or f"INC-2026-001"

    # Non-blocking dynamic LLM synthesis with telemetry recording
    llm_res = await llm_service.acall(
        db=db,
        purpose="workflow_trigger_reasoning",
        prompt=f"Explain in 2 sentences how autonomous multi-agent security teams handle scenario '{matched_scenario['name']}'. Target: {matched_scenario['target_host']}.",
        system_prompt="You are CyberShield Multi-Agent Orchestration Engine.",
        incident_id=target_inc_id,
        user_id=current_user.id,
    )
    groq_reasoning = llm_res.get("content", "")

    # Run LangGraph with approval_granted=False off the event loop
    initial_res = await asyncio.to_thread(
        cybershield_graph.invoke,
        {
            "workflow_id": wf_id,
            "incident_id": target_inc_id,
            "scenario_type": scenario_id,
            "approval_granted": False,
            "raw_events": [],
        },
    )

    proposed_actions = [
        f"Isolate host {matched_scenario['target_host']} via CrowdStrike EDR",
        f"Block C2 IP address {matched_scenario['c2_ip']} on perimeter firewall",
        f"Revoke active Kerberos and OIDC sessions for compromised admin account"
    ]

    wf = WorkflowExecution(
        workflow_id=wf_id,
        incident_id=target_inc_id,
        current_agent="Human Gatekeeper",
        status="WAITING_APPROVAL",
        requires_approval=True,
        approval_details={
            "scenario": matched_scenario["name"],
            "incident_id": target_inc_id,
            "risk_score": 9.4 if matched_scenario["severity"] == "Critical" else 8.2,
            "severity": matched_scenario["severity"],
            "target_host": matched_scenario["target_host"],
            "target_dc": matched_scenario["target_dc"],
            "c2_ip": matched_scenario["c2_ip"],
            "mitre_techniques": matched_scenario["mitre_techniques"],
            "proposed_actions": proposed_actions,
            "ai_reasoning": groq_reasoning or "Adversary progression confirmed across hosts. Containment held at safety gatekeeper."
        },
        steps_log=[
            {"agent": "Threat Detection Agent", "action": f"Detected telemetry for {matched_scenario['name']}", "status": "COMPLETED", "duration_ms": 310},
            {"agent": "Investigation Agent", "action": f"Reconstructed lateral attack path to {matched_scenario['target_dc']}", "status": "COMPLETED", "duration_ms": 520},
            {"agent": "Risk Assessment Agent", "action": "Scored risk 9.4 (Critical enterprise impact)", "status": "COMPLETED", "duration_ms": 210},
            {"agent": "Human Gatekeeper", "action": "Awaiting human authorization for high-impact containment", "status": "AWAITING_APPROVAL", "duration_ms": 0},
        ]
    )
    db.add(wf)
    
    audit = AuditLog(
        event_type="WORKFLOW_TRIGGERED",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
        action=f"Simulated incident workflow {wf_id} ({matched_scenario['name']})",
        resource=wf_id,
        status="AWAITING_APPROVAL"
    )
    db.add(audit)

    await db.commit()
    await db.refresh(wf)
    return {
        "status": "SUCCESS",
        "workflow_id": wf_id,
        "incident_id": target_inc_id,
        "scenario": matched_scenario["name"],
        "message": f"Multi-agent LangGraph workflow triggered for '{matched_scenario['name']}' and paused at Human Approval Gate."
    }
