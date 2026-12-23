from datetime import datetime
from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User, UserRole
from backend.app.models.incident import Incident, ResponsePlan
from backend.app.models.audit import AuditLog
from backend.app.schemas.incident import ResponsePlanResponse, ApprovalRequest

router = APIRouter(prefix="/response", tags=["Response & Remediation"])

@router.get("/plan/{incident_id}", response_model=ResponsePlanResponse)
async def get_response_plan(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await db.execute(select(ResponsePlan).filter(ResponsePlan.incident_id == incident_id))
    plan = result.scalars().first()
    if not plan:
        raise HTTPException(status_code=404, detail="Response plan not found for incident")
    return plan

@router.post("/plan/{plan_id}/approve")
async def approve_response_plan(
    plan_id: str,
    approval: ApprovalRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.INCIDENT_RESPONDER, UserRole.SECURITY_MANAGER, UserRole.ADMIN))
):
    result = await db.execute(select(ResponsePlan).filter(ResponsePlan.plan_id == plan_id))
    plan = result.scalars().first()
    if not plan:
        raise HTTPException(status_code=404, detail="Response plan not found")
    if plan.approval_status != "Pending Approval":
        raise HTTPException(status_code=409, detail=f"Response plan is already '{plan.approval_status}'")

    role_val = current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role)
    if any(a.get("action_type") in {"isolate_host", "block_subnet"} for a in (plan.actions or [])):
        if role_val not in {"security_manager", "ciso_admin", "admin"}:
            raise HTTPException(status_code=403, detail="Insufficient privileges for high-impact response plan")

    if approval.approved and approval.dry_run:
        db.add(
            AuditLog(
                event_type="ACTION_DRY_RUN",
                actor=current_user.username,
                role=role_val,
                action=f"Dry-run simulated response plan {plan_id}",
                resource=plan_id,
                status="DRY_RUN",
                details={"notes": approval.notes, "simulation_only": True},
            )
        )
        await db.commit()
        return {"status": plan.approval_status, "dry_run": True, "simulation_only": True, "message": "Dry-run simulation completed."}

    if approval.approved:
        plan.approval_status = "Approved"
        plan.approved_by = current_user.username
        plan.approval_timestamp = datetime.utcnow()
        plan.is_dry_run = False

        for action in plan.actions:
            action["approved"] = True
            action["status"] = "EXECUTED"

        audit = AuditLog(
            event_type="RESPONSE_PLAN_APPROVED",
            actor=current_user.username,
            role=role_val,
            action=f"Approved containment plan {plan_id}",
            resource=plan_id,
            status="SUCCESS",
            details={"notes": approval.notes}
        )
        db.add(audit)
        await db.commit()
        await db.refresh(plan)
        return {"status": "SUCCESS", "message": "Response plan approved and execution initiated."}
    else:
        plan.approval_status = "Rejected"
        await db.commit()
        return {"status": "REJECTED", "message": "Response plan rejected by analyst."}

