from datetime import datetime
from typing import Optional, List, Dict, Any, Union
from pydantic import BaseModel, Field, ConfigDict

class SecurityEventCreate(BaseModel):
    source: str = Field(default="CrowdStrike EDR", json_schema_extra={"example": "CrowdStrike EDR"})
    event_type: str = Field(..., json_schema_extra={"example": "Suspicious PowerShell Execution"})
    severity: str = Field(default="Medium", json_schema_extra={"example": "High"})
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    affected_asset: Optional[str] = None
    user_identity: Optional[str] = None
    raw_payload: Dict[str, Any] = Field(default_factory=dict)

class SecurityEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    source: str
    event_type: str
    severity: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    affected_asset: Optional[str]
    user_identity: Optional[str]
    raw_payload: Dict[str, Any]
    timestamp: datetime

class ThreatAlertResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    alert_id: str
    event_id: Optional[str]
    threat_type: str
    affected_asset: str
    indicators: List[str]
    severity: str
    confidence: float
    evidence: List[Dict[str, Any]]
    mitre_technique: Optional[str]
    created_at: datetime

class AnalyzeThreatRequest(BaseModel):
    event_ids: List[str] = Field(..., description="List of event IDs to analyze and correlate")

class EventIngestRequest(BaseModel):
    events: Union[Dict[str, Any], List[Dict[str, Any]]] = Field(..., description="Single JSON event or list of JSON events")
    auto_correlate: bool = True

class EventIngestResponse(BaseModel):
    status: str
    ingested_count: int
    normalized_events: List[SecurityEventResponse]
    correlated_alerts: List[ThreatAlertResponse]
    escalated_incident_id: Optional[str] = None
    ai_threat_finding: Optional[str] = None

class ThreatIntelLookupRequest(BaseModel):
    ioc_type: str = Field(..., description="ip, domain, or sha256")
    ioc_value: str = Field(..., description="Indicator value e.g. 198.51.100.42")

class ThreatIntelLookupResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: Optional[int] = None
    ioc_type: str
    ioc_value: str
    reputation: str
    confidence_score: int
    threat_actor: Optional[str] = None
    malware_family: Optional[str] = None
    mitre_techniques: List[str] = Field(default_factory=list)
    asn: Optional[str] = None
    country: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    queried_by: str
    created_at: datetime
