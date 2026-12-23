from datetime import datetime, timedelta
from typing import List, Dict, Any
from fastapi import APIRouter, Depends
from sqlalchemy import func
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User, UserRole
from backend.app.models.audit import AuditLog, GuardrailEvent

router = APIRouter(prefix="/governance", tags=["Governance & Audit"])

@router.get("/audit-events")
async def list_audit_events(
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.SECURITY_MANAGER, UserRole.ADMIN))
) -> List[Dict[str, Any]]:
    result = await db.execute(select(AuditLog).order_by(AuditLog.timestamp.desc()).limit(limit))
    records = result.scalars().all()
    return [
        {
            "id": r.id,
            "event_type": r.event_type,
            "actor": r.actor,
            "role": r.role,
            "action": r.action,
            "resource": r.resource,
            "status": r.status,
            "details": r.details,
            "ip_address": r.ip_address,
            "timestamp": r.timestamp.isoformat(),
        }
        for r in records
    ]

@router.get("/policies")
async def list_governance_policies(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES)),
):
    since = datetime.utcnow() - timedelta(hours=24)
    events_res = await db.execute(
        select(GuardrailEvent).filter(GuardrailEvent.timestamp >= since)
    )
    events = events_res.scalars().all()
    total_24h = len(events)
    blocked_24h = sum(1 for e in events if (e.verdict or "").upper() == "BLOCK")
    masked_24h = sum(1 for e in events if (e.verdict or "").upper() == "MASK")
    target_events = [e for e in events if e.check_name == "target_protection"]
    injection_events = [e for e in events if e.check_name in {"prompt_injection", "pii_secret_mask"}]

    return [
        {
            "policy_id": "POL-SEC-01",
            "name": "Mandatory Human Approval for High-Impact Containment",
            "scope": "All autonomous agent containment actions impacting >0 production endpoints",
            "enforcement": "Strict Guardrail (Orchestrator Gate)",
            "status": "Active" if target_events else "Not triggered yet",
            "events_24h": len(target_events),
            "blocked_count": sum(1 for e in target_events if e.verdict == "BLOCK"),
            "masked_count": 0,
            "compliance_frameworks": ["NIST CSF RS.MI-01", "ISO 27001 A.5.26"],
        },
        {
            "policy_id": "POL-SEC-02",
            "name": "Untrusted Context Sanitization & Prompt Injection Shield",
            "scope": "Ingested SIEM logs, chat inputs, and RAG external chunks",
            "enforcement": "Input Guardrail Filter",
            "status": "Active" if injection_events else "Not triggered yet",
            "events_24h": len(injection_events),
            "blocked_count": blocked_24h,
            "masked_count": masked_24h,
            "compliance_frameworks": ["OWASP Top 10 for LLM Applications LLM01"],
        },
        {
            "policy_id": "POL-SEC-03",
            "name": "Context Freshness & Stale Document Filter",
            "scope": "RAG Knowledge Base & Playbook Retrieval",
            "enforcement": "Pre-ranking metadata cutoff filter",
            "status": "Active" if total_24h > 0 else "Not triggered yet",
            "events_24h": total_24h,
            "blocked_count": blocked_24h,
            "masked_count": masked_24h,
            "compliance_frameworks": ["NIST CSF PR.IP-01"],
        },
        {
            "policy_id": "POL-SEC-04",
            "name": "Dry-Run Simulation Requirement Before Active Firewall Injections",
            "scope": "Edge router ACLs and perimeter security rules",
            "enforcement": "Pre-execution simulation validation",
            "status": "Active" if target_events else "Not triggered yet",
            "events_24h": len(target_events),
            "blocked_count": sum(1 for e in target_events if e.verdict == "BLOCK"),
            "masked_count": 0,
            "compliance_frameworks": ["ISO 27001 A.8.19"],
        },
    ]

