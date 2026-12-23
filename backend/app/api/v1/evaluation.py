from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.evaluation.evaluator import evaluator
from backend.app.models.user import User, UserRole

router = APIRouter(prefix="/evaluation", tags=["Model & Agent Evaluation"])


@router.get("/summary")
async def get_evaluation_summary(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES)),
):
    return await evaluator.get_summary(db)


@router.post("/run")
async def run_evaluation(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN)),
):
    return await evaluator.run_benchmark(db=db, dataset_name="backend/eval/dataset.jsonl")
