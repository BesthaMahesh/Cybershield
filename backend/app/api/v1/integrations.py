from typing import List, Dict, Any
from fastapi import APIRouter, Depends
from backend.app.core.security import get_current_user
from backend.app.models.user import User
from backend.app.integrations.adapters import connectors

router = APIRouter(prefix="/integrations", tags=["Integrations & Connectors"])

@router.get("", response_model=List[Dict[str, Any]])
async def list_integrations(current_user: User = Depends(get_current_user)):
    return connectors.get_all_connectors_status()

@router.post("/{connector_id}/test", response_model=Dict[str, Any])
async def test_integration_connector(
    connector_id: str,
    current_user: User = Depends(get_current_user)
):
    return connectors.test_connector(connector_id)

