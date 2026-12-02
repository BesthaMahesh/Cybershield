from fastapi import APIRouter

from backend.app.api.v1.auth import router as auth_router
from backend.app.api.v1.dashboard import router as dashboard_router
from backend.app.api.v1.threats import router as threats_router
from backend.app.api.v1.threat_intel import router as threat_intel_router
from backend.app.api.v1.incidents import router as incidents_router
from backend.app.api.v1.investigations import router as investigations_router
from backend.app.api.v1.agents import router as agents_router
from backend.app.api.v1.knowledge import router as knowledge_router
from backend.app.api.v1.mcp import router as mcp_router
from backend.app.api.v1.response import router as response_router
from backend.app.api.v1.governance import router as governance_router
from backend.app.api.v1.evaluation import router as evaluation_router
from backend.app.api.v1.observability import router as observability_router
from backend.app.api.v1.admin import router as admin_router
from backend.app.api.v1.chat import router as chat_router
from backend.app.api.v1.integrations import router as integrations_router
from backend.app.api.v1.feedback import router as feedback_router

api_router = APIRouter()

api_router.include_router(auth_router)
api_router.include_router(dashboard_router)
api_router.include_router(threats_router)
api_router.include_router(threat_intel_router)
api_router.include_router(incidents_router)
api_router.include_router(investigations_router)
api_router.include_router(agents_router)
api_router.include_router(knowledge_router)
api_router.include_router(mcp_router)
api_router.include_router(response_router)
api_router.include_router(governance_router)
api_router.include_router(evaluation_router)
api_router.include_router(observability_router)
api_router.include_router(admin_router)
api_router.include_router(chat_router)
api_router.include_router(integrations_router)
api_router.include_router(feedback_router)
