from datetime import datetime
from typing import Dict, Any, Optional
from pydantic import BaseModel
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User
from backend.app.models.audit import AuditLog

router = APIRouter(prefix="/feedback", tags=["Human Review & Feedback Loop"])

class FeedbackSubmission(BaseModel):
    target_type: str # incident, agent_recommendation, rag_answer, risk_score
    target_id: str
    is_positive: bool
    rating: int # 1 to 5
    feedback_notes: Optional[str] = None

@router.post("", response_model=Dict[str, Any])
async def submit_human_feedback(
    feedback: FeedbackSubmission,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    audit = AuditLog(
        event_type="HUMAN_FEEDBACK_RECORDED",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
        action=f"Human Feedback submitted for {feedback.target_type} ({feedback.target_id}): {'Positive' if feedback.is_positive else 'Negative'}",
        resource=feedback.target_id,
        status="RECORDED",
        details={
            "rating": feedback.rating,
            "is_positive": feedback.is_positive,
            "notes": feedback.feedback_notes,
            "timestamp": datetime.utcnow().isoformat(),
        }
    )
    db.add(audit)
    await db.commit()

    return {
        "status": "RECORDED",
        "message": "Analyst feedback incorporated into continuous model evaluation loop.",
        "target_id": feedback.target_id,
        "recorded_at": datetime.utcnow()
    }

