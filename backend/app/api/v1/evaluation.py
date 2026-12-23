from fastapi import APIRouter, Depends
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User, UserRole
from backend.app.evaluation.evaluator import evaluator

router = APIRouter(prefix="/evaluation", tags=["Model & Agent Evaluation"])


@router.get("/summary")
async def get_evaluation_summary(current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    return evaluator.get_summary()


@router.post("/run")
async def run_evaluation(current_user: User = Depends(require_roles(UserRole.ADMIN))):
    return evaluator.run_benchmark("CICIDS-2018 / MITRE ATT&CK Benchmark Suite")
