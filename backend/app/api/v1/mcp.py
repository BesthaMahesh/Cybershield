from typing import List, Dict, Any
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import get_current_user
from backend.app.models.user import User
from backend.app.mcp.server import mcp_server
from backend.app.schemas.mcp import MCPToolDefinition, ToolExecuteRequest, ToolExecuteResponse

router = APIRouter(prefix="/mcp", tags=["Model Context Protocol"])

@router.get("/tools", response_model=List[MCPToolDefinition])
async def list_tools(current_user: User = Depends(get_current_user)):
    return mcp_server.list_tools()

@router.post("/tools/{name}/execute", response_model=ToolExecuteResponse)
async def execute_tool(
    name: str,
    req: ToolExecuteRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    result = await mcp_server.execute_tool(
        db=db,
        current_user=current_user,
        tool_name=name,
        arguments=req.arguments,
        dry_run=req.dry_run,
        approval_token=req.approval_token
    )
    return result

