from datetime import datetime, timedelta
from typing import Dict, Any, List
from fastapi import APIRouter, Depends
from sqlalchemy.future import select
from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User
from backend.app.models.threat_event import SecurityEvent, ThreatAlert
from backend.app.models.incident import Incident, ProposedAction, AgentStep, AgentRun
from backend.app.models.audit import AuditLog

router = APIRouter(prefix="/dashboard", tags=["Dashboard"])

@router.get("/summary")
async def get_dashboard_summary(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
) -> Dict[str, Any]:
    # Total threats detected
    threats_res = await db.execute(select(func.count(SecurityEvent.id)))
    total_threats = threats_res.scalar() or 0

    # Incident counts from single source of truth (DB)
    incidents_res = await db.execute(select(Incident).order_by(Incident.created_at.desc()))
    all_incidents = incidents_res.scalars().all()
    
    total_incidents = len(all_incidents)
    # Define "Open" = not Resolved / Closed (Requirement 5)
    open_incidents = sum(
        1 for inc in all_incidents 
        if inc.status not in ["Resolved", "Closed"]
    )
    contained_incidents = sum(
        1 for inc in all_incidents 
        if inc.status in ["Containment", "Contained"]
    )
    critical_incidents = sum(
        1 for inc in all_incidents 
        if inc.severity == "Critical" and inc.status not in ["Resolved", "Closed"]
    )
    high_incidents = sum(
        1 for inc in all_incidents 
        if inc.severity == "High" and inc.status not in ["Resolved", "Closed"]
    )
    resolved_incidents = sum(
        1 for inc in all_incidents 
        if inc.status in ["Resolved", "Closed"]
    )

    # Pending actions count from single source of truth proposed_actions table
    act_res = await db.execute(select(ProposedAction).filter(ProposedAction.status == "Pending").order_by(ProposedAction.created_at.desc()))
    pending_actions_list = act_res.scalars().all()
    pending_approvals_count = len(pending_actions_list)

    # Human approved count from audit_logs
    audit_res = await db.execute(select(func.count(AuditLog.id)).filter(AuditLog.event_type == "ACTION_APPROVED"))
    human_approved_count = audit_res.scalar() or 0

    # Computed MTTD / MTTR from actual DB records (null/0 when unavailable)
    avg_step_ms = (await db.execute(select(func.avg(AgentStep.duration_ms)))).scalar()
    mttd = round(float(avg_step_ms) / 60000.0, 2) if avg_step_ms else 0.0
    mttr_vals = [
        max(0.0, (inc.updated_at - inc.created_at).total_seconds() / 60.0)
        for inc in all_incidents
        if inc.status in ["Resolved", "Closed"] and inc.updated_at and inc.created_at
    ]
    mttr = round(sum(mttr_vals) / len(mttr_vals), 1) if mttr_vals else 0.0
    auto_resolved_pct = round((resolved_incidents / total_incidents * 100), 1) if total_incidents > 0 else 0.0

    # Active running agents for the "Agents live" widget (only actual Running/Waiting steps)
    active_steps_res = await db.execute(
        select(AgentStep).filter(AgentStep.status.in_(["Running", "Waiting for human"])).order_by(AgentStep.started_at.desc()).limit(5)
    )
    active_steps = active_steps_res.scalars().all()

    agents_live = [
        {
            "agent_name": s.agent_name,
            "incident_id": s.incident_id,
            "status": s.status,
            "duration_ms": s.duration_ms or 0,
            "tools_called_count": len(s.tools_called or [])
        }
        for s in active_steps
    ]

    # Severity distribution
    severity_dist = {
        "Critical": sum(1 for inc in all_incidents if inc.severity == "Critical"),
        "High": sum(1 for inc in all_incidents if inc.severity == "High"),
        "Medium": sum(1 for inc in all_incidents if inc.severity == "Medium"),
        "Low": sum(1 for inc in all_incidents if inc.severity == "Low"),
    }

    # Recent high-priority alerts
    alerts_res = await db.execute(select(ThreatAlert).order_by(ThreatAlert.created_at.desc()).limit(5))
    recent_alerts = alerts_res.scalars().all()

    # Formatted pending actions payload for Dashboard "Needs your approval" panel
    inc_map = {inc.incident_id: inc for inc in all_incidents}
    pending_actions_payload = []
    for a in pending_actions_list:
        inc = inc_map.get(a.incident_id)
        pending_actions_payload.append({
            "action_id": a.action_id,
            "incident_id": a.incident_id,
            "incident_title": inc.title if inc else "Security Anomaly",
            "severity": inc.severity if inc else "High",
            "action_title": a.action_title,
            "action_type": a.action_type,
            "target": a.target,
            "tool_mechanism": a.tool_mechanism,
            "impact": a.impact,
            "confidence": a.confidence,
            "mitre_technique": a.mitre_technique,
            "justification": a.justification,
            "created_at": a.created_at.isoformat()
        })

    return {
        "metrics": {
            "total_threats_detected": total_threats,
            "active_incidents": open_incidents,
            "open_incidents": open_incidents,
            "contained_incidents": contained_incidents,
            "critical_incidents": critical_incidents,
            "high_incidents": high_incidents,
            "resolved_incidents": resolved_incidents,
            "pending_approvals_count": pending_approvals_count,
            "human_approved_count": human_approved_count,
            "autonomous_mitigation_rate": auto_resolved_pct,
            "mean_time_to_detect_min": mttd,
            "mean_time_to_respond_min": mttr,
        },
        "pending_actions": pending_actions_payload,
        "agents_live": agents_live,
        "severity_distribution": severity_dist,
        "recent_alerts": [
            {
                "alert_id": a.alert_id,
                "threat_type": a.threat_type,
                "affected_asset": a.affected_asset,
                "severity": a.severity,
                "confidence": a.confidence,
                "created_at": a.created_at.isoformat(),
            }
            for a in recent_alerts
        ],
    }
