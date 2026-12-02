from typing import TypedDict, List, Dict, Any, Optional
from datetime import datetime

class CyberShieldState(TypedDict):
    workflow_id: str
    incident_id: str
    scenario_type: str
    raw_events: List[Dict[str, Any]]
    
    # Agent 1: Threat Detection
    threat_findings: Dict[str, Any]
    preliminary_severity: str
    mitre_techniques: List[str]
    confidence_score: float
    
    # Agent 2: Investigation
    timeline: List[Dict[str, Any]]
    affected_assets: List[str]
    compromised_identities: List[str]
    attack_path_summary: str
    
    # Agent 3: Risk Assessment
    risk_score: float
    business_impact: str
    data_exposure_risk: str
    
    # Human Gatekeeper
    requires_approval: bool
    approval_granted: Optional[bool]
    approved_by: Optional[str]
    analyst_comments: Optional[str]
    
    # Agent 4: Response
    proposed_actions: List[Dict[str, Any]]
    executed_actions: List[Dict[str, Any]]
    dry_run: bool
    
    # Agent 5: Recovery
    recovery_checklist: List[Dict[str, Any]]
    hardening_recommendations: List[str]
    
    # Agent 6: Reporting & Compliance
    executive_summary: str
    compliance_mappings: Dict[str, List[str]] # NIST CSF, ISO 27001, MITRE ATT&CK
    evidence_trail: List[Dict[str, Any]]
    workflow_status: str # RUNNING, AWAITING_APPROVAL, COMPLETED, FAILED

