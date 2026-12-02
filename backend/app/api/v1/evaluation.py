from fastapi import APIRouter, Depends
from backend.app.core.security import get_current_user
from backend.app.models.user import User
from backend.app.evaluation.evaluator import evaluator

router = APIRouter(prefix="/evaluation", tags=["Model & Agent Evaluation"])

@router.get("/summary")
async def get_evaluation_summary(current_user: User = Depends(get_current_user)):
    return evaluator.get_summary()

@router.post("/run")
async def run_evaluation(current_user: User = Depends(get_current_user)):
    return evaluator.run_benchmark("CICIDS-2018 / MITRE ATT&CK Benchmark Suite")

