from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

class MCPToolDefinition(BaseModel):
    name: str
    description: str
    parameters: Dict[str, Any]
    required_role: str = "soc_analyst"
    is_high_impact: bool = False
    rate_limit_per_min: int = 60
    supports_dry_run: bool = True
    category: str = "investigation" # investigation, containment, remediation, enrichment

class ToolExecuteRequest(BaseModel):
    tool_name: str
    arguments: Dict[str, Any] = Field(default_factory=dict)
    dry_run: bool = True
    approval_token: Optional[str] = None

class ToolExecuteResponse(BaseModel):
    tool_name: str
    status: str # SUCCESS, DRY_RUN_SUCCESS, DENIED, FAILED
    result: Any
    dry_run: bool
    execution_time_ms: float
    audit_id: str
    timestamp: datetime

