from typing import List, Dict, Any
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User
from backend.app.mcp.server import mcp_server
from backend.app.schemas.mcp import MCPToolDefinition, ToolExecuteRequest, ToolExecuteResponse

router = APIRouter(prefix="/mcp", tags=["Model Context Protocol"])

@router.get("/tools", response_model=List[MCPToolDefinition])
async def list_tools(current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    return mcp_server.list_tools()

@router.post("/tools/{name}/execute", response_model=ToolExecuteResponse)
async def execute_tool(
    name: str,
    req: ToolExecuteRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    from fastapi import HTTPException
    tool_def = mcp_server.tools.get(name)
    user_role = current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role)
    if tool_def and tool_def.get("is_high_impact") and not req.dry_run and user_role == "soc_analyst":
        raise HTTPException(status_code=403, detail="SOC Analysts cannot execute live high-impact MCP containment tools")
    result = await mcp_server.execute_tool(
        db=db,
        current_user=current_user,
        tool_name=name,
        arguments=req.arguments,
        dry_run=req.dry_run,
        approval_token=req.approval_token
    )
    return result

