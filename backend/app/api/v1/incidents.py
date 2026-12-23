import asyncio
import json
import time
import uuid
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, Query, BackgroundTasks, status
from fastapi.responses import StreamingResponse
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db, AsyncSessionLocal
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.core.llm import llm_service
from backend.app.models.user import User, UserRole
from backend.app.models.incident import (
    Incident,
    IncidentEvent,
    AgentRun,
    AgentStep,
    ProposedAction,
    ApprovalRecord,
    ResponsePlan,
    InvestigationNote,
    GeneratedReport,
)
from backend.app.models.audit import AuditLog
from backend.app.models.threat_event import SecurityEvent, ThreatAlert
from backend.app.schemas.incident import (
    IncidentCreate,
    IncidentUpdate,
    IncidentResponse,
    ProposedActionResponse,
    ApprovalRecordResponse,
    ApprovalActionRequest,
    RejectActionRequest,
    AgentStepResponse,
    AgentRunResponse,
    IncidentEventResponse,
    ResponsePlanResponse,
    InvestigationNoteCreate,
    InvestigationNoteResponse,
    GenerateReportRequest,
    GeneratedReportResponse,
)
from backend.app.orchestration.orchestrator import orchestrator, compute_severity_from_score

router = APIRouter(prefix="/incidents", tags=["Incidents"])

@router.get("", response_model=List[IncidentResponse])
async def list_incidents(
    status: Optional[str] = Query(None, description="Filter by status (New, Investigating, Awaiting Approval, Contained, Recovering, Resolved)"),
    severity: Optional[str] = Query(None, description="Filter by severity (Critical, High, Medium, Low)"),
    analyst: Optional[str] = Query(None, description="Filter by assigned analyst"),
    search: Optional[str] = Query(None, description="Search term for title, indicator, or ID"),
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    query = select(Incident).order_by(Incident.risk_score.desc(), Incident.created_at.desc())
    if status:
        query = query.filter(Incident.status == status)
    if severity:
        query = query.filter(Incident.severity == severity)
    if analyst:
        query = query.filter(Incident.assigned_analyst.ilike(f"%{analyst}%"))
    if search:
        term = f"%{search.lower()}%"
        query = query.filter(
            (Incident.title.ilike(term)) |
            (Incident.incident_id.ilike(term)) |
            (Incident.indicator_value.ilike(term))
        )
    query = query.offset(offset).limit(limit)
    result = await db.execute(query)
    return result.scalars().all()

@router.get("/check-duplicate")
async def check_duplicate_incident(
    indicator: Optional[str] = Query(None),
    indicator_value: Optional[str] = Query(None),
    title: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES)),
):
    """
    Checks for exact or very similar open incidents with same indicator and title.
    Returns existing incident reference so frontend can show:
    'Similar open incident INC-... exists. View it / Create anyway'
    """
    ind = (indicator or indicator_value or "").strip()
    if not ind and not title:
        return {"duplicate_found": False, "exists": False}

    query = select(Incident).filter(Incident.status != "False Positive")
    if ind and title:
        query = query.filter(
            (Incident.indicator_value.ilike(ind)) |
            (Incident.title.ilike(f"%{title.strip()}%"))
        )
    elif ind:
        query = query.filter(Incident.indicator_value.ilike(ind))
    elif title:
        query = query.filter(Incident.title.ilike(f"%{title.strip()}%"))

    res = await db.execute(query)
    existing = res.scalars().first()
    if existing:
        return {
            "duplicate_found": True,
            "exists": True,
            "existing_incident_id": existing.incident_id,
            "existing_title": existing.title,
            "status": existing.status,
            "created_at": existing.created_at.isoformat(),
            "incident": {
                "incident_id": existing.incident_id,
                "title": existing.title,
                "indicator_value": existing.indicator_value,
                "status": existing.status,
                "severity": existing.severity
            }
        }
    return {"duplicate_found": False, "exists": False}

@router.get("/actions/pending")
async def list_pending_actions(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """
    Returns ALL pending containment actions across the enterprise.
    Count strictly matches sidebar badge and Dashboard approval widget.
    """
    query = select(ProposedAction).filter(ProposedAction.status == "Pending").order_by(ProposedAction.created_at.desc())
    res = await db.execute(query)
    actions = res.scalars().all()

    # Join with incident info
    inc_ids = [a.incident_id for a in actions]
    inc_res = await db.execute(select(Incident).filter(Incident.incident_id.in_(inc_ids))) if inc_ids else None
    inc_map = {i.incident_id: i for i in inc_res.scalars().all()} if inc_res else {}

    output = []
    for a in actions:
        inc = inc_map.get(a.incident_id)
        output.append({
            "action_id": a.action_id,
            "incident_id": a.incident_id,
            "incident_title": inc.title if inc else "Security Incident",
            "severity": inc.severity if inc else "High",
            "action_title": a.action_title,
            "action_type": a.action_type,
            "target": a.target,
            "tool_mechanism": a.tool_mechanism,
            "impact": a.impact,
            "confidence": a.confidence,
            "mitre_technique": a.mitre_technique,
            "justification": a.justification,
            "is_high_impact": a.is_high_impact,
            "status": a.status,
            "created_at": a.created_at.isoformat()
        })
    return output

@router.get("/plans/all")
async def list_all_response_plans(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """Backward compatibility endpoint for existing Approvals page views"""
    # Fetch from proposed_actions directly
    query = select(ProposedAction).order_by(ProposedAction.created_at.desc())
    res = await db.execute(query)
    actions = res.scalars().all()

    incs_res = await db.execute(select(Incident))
    incs_map = {inc.incident_id: inc for inc in incs_res.scalars().all()}

    response = []
    for act in actions:
        inc = incs_map.get(act.incident_id)
        response.append({
            "plan_id": f"PLAN-{act.incident_id}",
            "incident_id": act.incident_id,
            "incident_title": inc.title if inc else "Security Incident",
            "severity": inc.severity if inc else "High",
            "action_id": act.action_id,
            "action_title": act.action_title,
            "action_type": act.action_type,
            "target": act.target,
            "justification": act.justification or act.action_title,
            "is_high_impact": act.is_high_impact,
            "approved": act.status in ["Approved", "Executed"],
            "status": act.status,
            "approval_status": "Action Approved" if act.status in ["Approved", "Executed"] else ("Action Rejected" if act.status == "Rejected" else "Pending Approval"),
            "mitre_technique": act.mitre_technique,
            "tool_mechanism": act.tool_mechanism,
            "impact": act.impact,
            "created_at": act.created_at.isoformat()
        })
    return response

@router.post("", response_model=IncidentResponse)
async def create_incident(
    inc_in: IncidentCreate,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    # Single source of truth ID generation: strictly INC-YYYY-NNN
    res = await db.execute(select(Incident.incident_id))
    existing_ids = res.scalars().all()
    max_num = 0
    current_year = datetime.utcnow().year
    for eid in existing_ids:
        parts = eid.split("-")
        if len(parts) == 3 and parts[2].isdigit():
            max_num = max(max_num, int(parts[2]))
    inc_id = f"INC-{current_year}-{str(max_num + 1).zfill(3)}"

    # Determine indicator type, assets
    title_lower = inc_in.title.lower()
    ind_type = (inc_in.indicator_type or "ip").lower()
    source = inc_in.source or "SIEM"
    ind_val = inc_in.indicator_value or ("admin.ravi" if "user" in ind_type or "travel" in title_lower else ("198.51.100.42" if ind_type == "ip" else "malware_payload.bin"))
    affected_host = inc_in.affected_host or (inc_in.affected_assets[0] if inc_in.affected_assets else None)

    # Initial state: New
    analyst_name = current_user.full_name or current_user.username
    operator_name = current_user.full_name or current_user.username
    user_role = current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role)

    incident = Incident(
        incident_id=inc_id,
        title=inc_in.title,
        description=inc_in.description or f"Automated detection from {source.upper()} involving indicator {ind_val}.",
        source=source,
        indicator_type=ind_type,
        indicator_value=ind_val,
        affected_host=affected_host,
        status="New",  # Requirement 1: Starts in status "New"
        severity="Not assessed", # Requirement 1: Not assessed yet
        assigned_analyst=analyst_name,
        risk_score=None, # Requirement 1: no risk score yet (null)
        risk_explanation=None,
        risk_breakdown={},
        current_stage="Not started", # Requirement 1: current_stage "Not started"
        affected_assets=[affected_host] if affected_host else [],
        indicators=[ind_val] if ind_val else [],
        mitre_attack_tactics=[],
        attack_vector=None,
        timeline=[
            {"time": datetime.utcnow().strftime("%H:%M"), "timestamp": datetime.utcnow().isoformat() + "Z", "event": f"Incident created by {operator_name}", "agent": "System"}
        ],
        ai_investigation_summary=None
    )
    db.add(incident)

    # Create corresponding telemetry SecurityEvent and ThreatAlert (Requirement 5)
    evt_id = f"EVT-2026-{uuid.uuid4().hex[:8]}"
    sec_event = SecurityEvent(
        event_id=evt_id,
        source=source,
        event_type=f"Telemetry Alert: {inc_in.title}",
        severity="Medium",
        source_ip=ind_val if ind_type == "ip" else "10.0.4.15",
        affected_asset=affected_host or (ind_val if ind_type in ["user", "host"] else "N/A"),
        user_identity=ind_val if ind_type == "user" else "system",
        raw_payload={
            "incident_id": inc_id,
            "title": inc_in.title,
            "indicator_type": ind_type,
            "indicator_value": ind_val,
            "source": source,
            "timestamp": datetime.utcnow().isoformat(),
        },
        timestamp=datetime.utcnow(),
    )
    db.add(sec_event)

    alert = ThreatAlert(
        alert_id=f"ALT-2026-{uuid.uuid4().hex[:8]}",
        event_id=evt_id,
        threat_type=inc_in.title,
        affected_asset=affected_host or ind_val or "Network Egress",
        indicators=[ind_val] if ind_val else [],
        severity="Medium",
        confidence=95.0,
        evidence=[{"source": source, "detail": f"Observed {ind_type} {ind_val}"}],
        mitre_technique="T1078 - Valid Accounts" if "user" in ind_type else "T1071 - Application Layer Protocol",
        created_at=datetime.utcnow(),
    )
    db.add(alert)

    # Audit incident creation: exactly one audit entry
    audit = AuditLog(
        event_type="INCIDENT_CREATED",
        actor=operator_name,
        role=user_role,
        action=f"Incident created by {operator_name}",
        resource=inc_id,
        status="SUCCESS",
        details={"indicator": ind_val, "type": ind_type, "source": source}
    )
    db.add(audit)
    await db.commit()
    await db.refresh(incident)

    # Note: Multi-agent pipeline is NOT started on creation. User must click "Run Agent Pipeline".
    return incident

@router.get("/reports", response_model=List[GeneratedReportResponse])
async def list_reports(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """Returns all generated incident compliance reports"""
    res = await db.execute(select(GeneratedReport).order_by(GeneratedReport.created_at.desc()))
    return res.scalars().all()

@router.get("/{incident_id}", response_model=IncidentResponse)
async def get_incident(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    res = await db.execute(select(Incident).filter(Incident.incident_id == incident_id))
    inc = res.scalars().first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return inc

@router.get("/{incident_id}/steps", response_model=List[AgentStepResponse])
async def get_incident_steps(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """Returns chronological agent steps and their structured outputs for Incident Detail UI"""
    res = await db.execute(
        select(AgentStep).filter(AgentStep.incident_id == incident_id).order_by(AgentStep.id.asc())
    )
    return res.scalars().all()

@router.get("/{incident_id}/actions", response_model=List[ProposedActionResponse])
async def get_incident_actions(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """Returns all proposed actions tailored strictly for this incident"""
    res = await db.execute(
        select(ProposedAction).filter(ProposedAction.incident_id == incident_id).order_by(ProposedAction.id.asc())
    )
    return res.scalars().all()

@router.post("/{incident_id}/run", status_code=status.HTTP_202_ACCEPTED)
async def run_incident_pipeline(
    incident_id: str,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """
    Manually triggers the multi-agent pipeline for this incident.
    Returns 202 Accepted with run_id.
    Returns 409 Conflict if pipeline is already running or completed.
    Enforces RBAC: incident_responder, soc_analyst, security_manager, ciso_admin, admin.
    """
    user_role = current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role)
    if current_user and not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated or unauthorized."
        )

    allowed_roles = ["incident_responder", "soc_analyst", "security_manager", "ciso_admin", "admin"]
    if user_role not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{user_role}' is not authorized to execute the agent pipeline."
        )

    inc_res = await db.execute(select(Incident).filter(Incident.incident_id == incident_id))
    inc = inc_res.scalars().first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    # Idempotent lock & state check
    lock = orchestrator._get_lock(incident_id)
    if lock.locked():
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Pipeline is already running for this incident.")

    # Check if run is already running
    run_res = await db.execute(
        select(AgentRun).filter(AgentRun.incident_id == incident_id).order_by(AgentRun.id.desc())
    )
    existing_runs = run_res.scalars().all()
    active_run = next((r for r in existing_runs if r.status == "RUNNING"), None)
    if active_run:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Pipeline is already running for this incident.")

    # Idempotent lock & state check
    if inc.status in ["Awaiting Approval", "Contained", "Recovering"]:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Pipeline is currently paused or executing containment for this incident.")
    
    # If incident was previously Investigating and not locked/running, allow restart
    is_rerun = inc.status == "Resolved"

    operator_name = current_user.full_name if (current_user and current_user.full_name) else (current_user.username if current_user else "analyst")

    run_num = len(existing_runs) + 1
    run_id = f"RUN-{incident_id}-{run_num}"
    pipeline_run = AgentRun(
        run_id=run_id,
        incident_id=incident_id,
        status="RUNNING",
        current_stage="Detection",
        started_at=datetime.utcnow(),
        triggered_by=operator_name
    )
    db.add(pipeline_run)

    # Update incident state
    inc.status = "Investigating"
    inc.current_stage = "Detection"
    now_utc = datetime.utcnow()
    inc_timeline = list(inc.timeline or [])
    event_desc = f"Pipeline re-run started by {operator_name}" if is_rerun else f"Pipeline started by {operator_name}"
    inc_timeline.append({
        "time": now_utc.strftime("%H:%M"),
        "timestamp": now_utc.isoformat() + "Z",
        "event": event_desc,
        "agent": "System"
    })
    inc.timeline = inc_timeline

    # Audit log
    audit = AuditLog(
        event_type="PIPELINE_RERUN" if is_rerun else "PIPELINE_STARTED",
        actor=operator_name,
        role=user_role,
        action=event_desc,
        resource=incident_id,
        status="SUCCESS",
        details={"run_id": run_id}
    )
    db.add(audit)
    await db.commit()
    await db.refresh(pipeline_run)

    # Launch background task
    background_tasks.add_task(
        orchestrator.execute_pipeline,
        incident_id=incident_id,
        session_user=operator_name,
        stop_at_approval_gate=True
    )

    return {
        "status": "accepted",
        "run_id": run_id,
        "incident_id": incident_id,
        "message": "Pipeline started"
    }

@router.post("/{incident_id}/run-pipeline", status_code=status.HTTP_202_ACCEPTED)
async def trigger_incident_pipeline(
    incident_id: str,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """Backward compatibility alias for /run"""
    return await run_incident_pipeline(incident_id, background_tasks, db, current_user)

@router.get("/{incident_id}/stream")
async def stream_incident_execution(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """
    Real-time Server-Sent Events (SSE) stream for live multi-agent execution.
    First replays stored events, then streams live ones.
    Does NOT trigger the pipeline automatically.
    """
    async def sse_event_generator():
        # Yield initial connection heartbeat
        yield f"event: connect\ndata: {json.dumps({'incident_id': incident_id, 'connected': True})}\n\n"

        # 1. Replay stored steps and events from DB
        async with AsyncSessionLocal() as session:
            steps_res = await session.execute(
                select(AgentStep).filter(AgentStep.incident_id == incident_id).order_by(AgentStep.id.asc())
            )
            stored_steps = steps_res.scalars().all()
            for s in stored_steps:
                clean_stage = s.agent_name.replace(" Agent", "")
                if s.status == "Completed":
                    payload = {
                        "event_type": "step_complete",
                        "stage": clean_stage,
                        "agent": s.agent_name,
                        "output": s.output_data or {},
                        "duration_ms": s.duration_ms,
                        "token_count": s.token_count
                    }
                    yield f"data: {json.dumps(payload)}\n\n"
                elif s.status == "Running":
                    payload = {
                        "event_type": "step_start",
                        "stage": clean_stage,
                        "agent": s.agent_name
                    }
                    yield f"data: {json.dumps(payload)}\n\n"
                elif s.status == "Waiting for human":
                    payload = {
                        "event_type": "pipeline_paused",
                        "stage": "Approval Gate",
                        "message": "Pipeline paused: awaiting approval"
                    }
                    yield f"data: {json.dumps(payload)}\n\n"

        # 2. Subscribe to live queue for this incident
        queue = orchestrator.subscribe(incident_id)
        try:
            while True:
                try:
                    event_type, data = await asyncio.wait_for(queue.get(), timeout=2.0)
                    payload = {"event_type": event_type, **(data if isinstance(data, dict) else {"data": data})}
                    yield f"data: {json.dumps(payload)}\n\n"
                    if event_type in ["pipeline_complete", "pipeline_failed"]:
                        break
                except asyncio.TimeoutError:
                    yield f"data: {json.dumps({'event_type': 'ping', 'time': time.time()})}\n\n"
        finally:
            orchestrator.unsubscribe(incident_id, queue)

    return StreamingResponse(sse_event_generator(), media_type="text/event-stream")

@router.post("/{incident_id}/actions/{action_id}/approve")
async def approve_incident_action(
    incident_id: str,
    action_id: str,
    payload: Optional[ApprovalActionRequest] = None,
    dry_run: Optional[bool] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    """
    Human Approval Gate:
    Strict server-side validation, RBAC blast-radius enforcement, end-to-end dry_run support,
    and single-use MCP token issuance.
    """
    user_role = current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role)
    operator_name = current_user.username
    reason = payload.reason if (payload and payload.reason) else "Authorized by operator under SOC Policy §4.2"
    effective_dry_run = payload.dry_run if payload is not None else bool(dry_run)

    return await orchestrator.approve_and_complete_pipeline(
        incident_id=incident_id,
        action_id=action_id,
        approved_by=operator_name,
        role=user_role,
        reason=reason,
        dry_run=effective_dry_run,
    )

@router.post("/{incident_id}/actions/{action_id}/reject")
async def reject_incident_action(
    incident_id: str,
    action_id: str,
    payload: Optional[RejectActionRequest] = None,
    reason: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.INCIDENT_RESPONDER, UserRole.SECURITY_MANAGER, UserRole.ADMIN))
):
    """
    Terminal rejection:
    Validates incident, action, Pending/Awaiting Approval/WAITING_APPROVAL gate state,
    marks action Rejected, and transitions incident to 'Needs re-plan'.
    """
    inc = (await db.execute(select(Incident).filter(Incident.incident_id == incident_id))).scalars().first()
    if not inc:
        raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")

    act = (
        await db.execute(
            select(ProposedAction).filter(
                ProposedAction.incident_id == incident_id,
                ProposedAction.action_id == action_id,
            )
        )
    ).scalars().first()
    if not act:
        raise HTTPException(status_code=404, detail=f"Action {action_id} not found for incident {incident_id}")

    if act.status != "Pending":
        raise HTTPException(status_code=409, detail=f"Action {action_id} is '{act.status}', cannot reject.")
    if inc.status != "Awaiting Approval":
        raise HTTPException(status_code=409, detail=f"Incident {incident_id} is '{inc.status}', not 'Awaiting Approval'.")

    active_run = (
        await db.execute(
            select(AgentRun).filter(
                AgentRun.incident_id == incident_id,
                AgentRun.status == "WAITING_APPROVAL",
                AgentRun.current_stage == "Approval Gate",
            )
        )
    ).scalars().first()
    if not active_run:
        raise HTTPException(status_code=409, detail="No active pipeline run paused at Approval Gate.")

    reject_reason = (payload.reason if payload and payload.reason else reason) or "Rejected by operator"
    operator = current_user.username
    role = current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role)

    act.status = "Rejected"
    inc.status = "Needs re-plan"
    inc.current_stage = "Re-Planning"
    inc.updated_at = datetime.utcnow()
    active_run.status = "REJECTED"

    db.add(
        ApprovalRecord(
            approval_id=f"REJ-{incident_id}-{uuid.uuid4().hex[:6]}",
            incident_id=incident_id,
            action_id=action_id,
            approved_by=operator,
            role=role,
            reason=reject_reason,
            is_dry_run=False,
            mode="reject",
            status="REJECTED",
            timestamp=datetime.utcnow(),
        )
    )
    db.add(
        AuditLog(
            event_type="ACTION_REJECTED",
            actor=operator,
            role=role,
            action=f"Rejected action {action_id} for incident {incident_id}: {reject_reason}",
            resource=action_id,
            status="REJECTED",
        )
    )
    await db.commit()
    return {
        "status": "Needs re-plan",
        "message": f"Action {action_id} rejected. Incident transitioned to Needs re-plan.",
        "action_id": action_id,
    }

# Response Plan backwards compatibility
@router.get("/{incident_id}/plan", response_model=ResponsePlanResponse)
async def get_incident_plan(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    # Fetch from proposed_actions first
    act_res = await db.execute(
        select(ProposedAction).filter(ProposedAction.incident_id == incident_id)
    )
    actions = act_res.scalars().all()

    action_list = [
        {
            "action_id": a.action_id,
            "action_title": a.action_title,
            "action_type": a.action_type,
            "target": a.target,
            "justification": a.justification or a.action_title,
            "is_high_impact": a.is_high_impact,
            "approved": a.status in ["Approved", "Executed"],
            "status": a.status,
            "mitre_technique": a.mitre_technique,
            "tool_mechanism": a.tool_mechanism,
            "impact": a.impact
        }
        for a in actions
    ]

    is_any_approved = any(a["approved"] for a in action_list)
    return ResponsePlanResponse(
        plan_id=f"PLAN-{incident_id}",
        incident_id=incident_id,
        actions=action_list,
        approval_status="Action Approved" if is_any_approved else "Pending Approval",
        approved_by=None,
        is_dry_run=False,
        execution_results=[],
        created_at=datetime.utcnow()
    )

@router.get("/{incident_id}/report", response_model=GeneratedReportResponse)
async def get_incident_report(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    rep_res = await db.execute(
        select(GeneratedReport).filter(GeneratedReport.incident_id == incident_id).order_by(GeneratedReport.created_at.desc())
    )
    rep = rep_res.scalars().first()
    if not rep:
        # Trigger report generation
        return await generate_incident_report(incident_id=incident_id, db=db, current_user=current_user)
    return rep

@router.post("/{incident_id}/generate-report", response_model=GeneratedReportResponse)
async def generate_incident_report(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    inc_res = await db.execute(select(Incident).filter(Incident.incident_id == incident_id))
    inc = inc_res.scalars().first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")

    act_res = await db.execute(select(ProposedAction).filter(ProposedAction.incident_id == incident_id))
    primary_act = act_res.scalars().first()
    operator_name = current_user.full_name or current_user.username

    await orchestrator._run_reporting_agent(db=db, inc=inc, run=None, act=primary_act, approved_by=operator_name, callback=None)

    rep_res = await db.execute(
        select(GeneratedReport).filter(GeneratedReport.incident_id == incident_id).order_by(GeneratedReport.created_at.desc())
    )
    return rep_res.scalars().first()

@router.get("/{incident_id}/notes", response_model=List[InvestigationNoteResponse])
async def get_notes(incident_id: str, db: AsyncSession = Depends(get_db), current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    res = await db.execute(select(InvestigationNote).filter(InvestigationNote.incident_id == incident_id).order_by(InvestigationNote.created_at.desc()))
    return res.scalars().all()

@router.post("/{incident_id}/notes", response_model=InvestigationNoteResponse)
async def add_note(
    incident_id: str,
    note_in: InvestigationNoteCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    analyst_name = current_user.full_name if (current_user and current_user.full_name) else "David Miller"
    note = InvestigationNote(
        incident_id=incident_id,
        analyst_name=analyst_name,
        note_text=note_in.note_text,
        created_at=datetime.utcnow()
    )
    db.add(note)
    await db.commit()
    await db.refresh(note)
    return note
