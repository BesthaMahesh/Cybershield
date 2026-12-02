from datetime import datetime
from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import get_current_user
from backend.app.models.user import User
from backend.app.models.incident import Incident, ResponsePlan
from backend.app.models.audit import AuditLog
from backend.app.schemas.incident import ResponsePlanResponse, ApprovalRequest

router = APIRouter(prefix="/response", tags=["Response & Remediation"])

@router.get("/plan/{incident_id}", response_model=ResponsePlanResponse)
async def get_response_plan(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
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
    current_user: User = Depends(get_current_user)
):
    result = await db.execute(select(ResponsePlan).filter(ResponsePlan.plan_id == plan_id))
    plan = result.scalars().first()
    if not plan:
        raise HTTPException(status_code=404, detail="Response plan not found")

    if approval.approved:
        plan.approval_status = "Approved"
        plan.approved_by = current_user.username
        plan.approval_timestamp = datetime.utcnow()
        plan.is_dry_run = approval.dry_run

        for action in plan.actions:
            action["approved"] = True
            action["status"] = "DRY_RUN_COMMITTED" if approval.dry_run else "EXECUTED"

        audit = AuditLog(
            event_type="RESPONSE_PLAN_APPROVED",
            actor=current_user.username,
            role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
            action=f"Approved containment plan {plan_id} (DryRun={approval.dry_run})",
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

