from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, ConfigDict, field_serializer

class IncidentCreate(BaseModel):
    title: str = Field(..., min_length=3, max_length=200)
    description: Optional[str] = Field(None, max_length=2000)
    source: Optional[str] = Field("SIEM", max_length=100)
    indicator_type: Optional[str] = Field("ip", max_length=50)
    indicator_value: Optional[str] = Field(None, max_length=500)
    affected_host: Optional[str] = Field(None, max_length=100)
    severity: Optional[str] = "Auto"
    affected_assets: List[str] = Field(default_factory=list)
    indicators: List[str] = Field(default_factory=list)
    mitre_attack_tactics: List[str] = Field(default_factory=list)
    attack_vector: Optional[str] = None

class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    status: Optional[str] = None
    severity: Optional[str] = None
    current_stage: Optional[str] = None
    assigned_analyst: Optional[str] = None
    risk_score: Optional[float] = None
    ai_investigation_summary: Optional[str] = None

class IncidentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    title: str
    description: Optional[str] = None
    source: Optional[str] = "SIEM"
    indicator_type: Optional[str] = "ip"
    indicator_value: Optional[str] = ""
    affected_host: Optional[str] = None
    severity: Optional[str] = "Not assessed"
    risk_score: Optional[float] = None # 0-100 everywhere, null before Risk Agent runs
    risk_explanation: Optional[str] = None
    risk_breakdown: Optional[Dict[str, Any]] = None
    status: str
    current_stage: Optional[str] = "Not started"
    assigned_analyst: str
    affected_assets: List[str] = Field(default_factory=list)
    indicators: List[str] = Field(default_factory=list)
    mitre_attack_tactics: List[str] = Field(default_factory=list)
    ai_investigation_summary: Optional[str] = None
    attack_vector: Optional[str] = None
    timeline: List[Dict[str, Any]] = Field(default_factory=list)
    created_at: datetime
    updated_at: datetime

    @field_serializer("created_at", "updated_at", check_fields=False)
    def serialize_datetime(self, dt: datetime, _info) -> Optional[str]:
        if dt is None:
            return None
        if dt.tzinfo is None:
            return dt.isoformat() + "Z"
        return dt.isoformat()

class ProposedActionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    action_id: str
    incident_id: str
    action_title: str
    action_type: str
    target: str
    tool_mechanism: str
    impact: Optional[str] = None
    confidence: float = 95.0
    mitre_technique: str = "T1078"
    justification: Optional[str] = None
    status: str = "Pending"
    is_high_impact: bool = True
    created_at: datetime

class ApprovalRecordResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    approval_id: str
    incident_id: str
    action_id: str
    approved_by: str
    role: str
    reason: Optional[str] = None
    is_dry_run: bool = False
    status: str = "APPROVED"
    timestamp: datetime

class ApprovalActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Optional[str] = Field("Approved by authorized analyst", max_length=500)
    dry_run: bool = False


class RejectActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: Optional[str] = Field("Rejected by operator", max_length=500)


class ApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approved: bool = True
    notes: Optional[str] = Field(None, max_length=500)
    dry_run: bool = False

class AgentStepResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    step_id: str
    run_id: str
    incident_id: str
    agent_name: str
    status: str
    duration_ms: int = 0
    token_count: int = 0
    tools_called: List[Dict[str, Any]] = Field(default_factory=list)
    input_summary: Optional[str] = None
    output_summary: Optional[str] = None
    output_data: Dict[str, Any] = Field(default_factory=dict)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None

class AgentRunResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    run_id: str
    incident_id: str
    status: str
    current_stage: str
    started_at: Optional[datetime] = None
    triggered_by: Optional[str] = "analyst"
    created_at: datetime
    updated_at: datetime

    @field_serializer("created_at", "updated_at", "started_at", check_fields=False)
    def serialize_datetime(self, dt: Optional[datetime], _info) -> Optional[str]:
        if dt is None:
            return None
        if dt.tzinfo is None:
            return dt.isoformat() + "Z"
        return dt.isoformat()

class IncidentEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    time: str
    timestamp: datetime
    event: str
    agent: str
    source: str
    details: Dict[str, Any] = Field(default_factory=dict)

class ResponsePlanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    plan_id: str
    incident_id: str
    actions: List[Dict[str, Any]]
    approval_status: str
    approved_by: Optional[str] = None
    is_dry_run: bool = False
    execution_results: List[Dict[str, Any]] = Field(default_factory=list)
    created_at: datetime

class InvestigationNoteCreate(BaseModel):
    note_text: str = Field(..., description="Analyst investigation commentary or evidence observations")

class InvestigationNoteResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: str
    analyst_name: str
    note_text: str
    created_at: datetime

class GenerateReportRequest(BaseModel):
    incident_id: str
    title: Optional[str] = None

class GeneratedReportResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    report_id: str
    incident_id: str
    title: str
    executive_summary: str
    severity: str
    risk_score: float
    verified_evidence: List[Any] = Field(default_factory=list)
    ai_recommendations: List[Any] = Field(default_factory=list)
    compliance_mappings: Dict[str, Any] = Field(default_factory=dict)
    markdown_content: Optional[str] = None
    created_at: datetime
    exported_by: str = "CyberShield AI"
