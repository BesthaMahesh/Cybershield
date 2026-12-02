from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field

class AgentInfo(BaseModel):
    name: str
    role: str
    status: str # Idle, Working, Paused, Awaiting Approval, Error
    current_task: Optional[str] = None
    processed_count: int = 0
    success_rate: float = 100.0
    latency_ms: float = 0.0

class WorkflowStep(BaseModel):
    step_id: str
    agent_name: str
    action: str
    status: str
    duration_ms: float
    input_summary: str
    output_summary: str
    timestamp: datetime

class WorkflowStateResponse(BaseModel):
    workflow_id: str
    incident_id: Optional[str]
    current_agent: str
    status: str
    requires_approval: bool
    approval_details: Dict[str, Any]
    steps: List[Dict[str, Any]]
    created_at: datetime
    updated_at: datetime

class WorkflowApprovalRequest(BaseModel):
    approved: bool
    analyst_comments: Optional[str] = None
    override_actions: Optional[List[Dict[str, Any]]] = None

class TriggerWorkflowRequest(BaseModel):
    event_ids: Optional[List[str]] = None
    incident_id: Optional[str] = None
    scenario_type: Optional[str] = "ransomware_lateral_movement"

