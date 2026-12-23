from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, Float, JSON, Boolean, ForeignKey
from backend.app.core.database import Base

class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(50), unique=True, index=True, nullable=False) # e.g. INC-2026-001
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    source = Column(String(100), default="SIEM", index=True) # Okta, Azure AD, Proofpoint, EDR, Firewall, SIEM, User report
    indicator_type = Column(String(50), default="ip", index=True) # user, email, ip, domain, hash
    indicator_value = Column(String(255), default="")
    affected_host = Column(String(150), nullable=True) # nullable: host ONLY if actually affected
    severity = Column(String(50), default="Not assessed", nullable=True) # Not assessed until Risk Agent runs
    risk_score = Column(Float, nullable=True, default=None) # null until Risk Agent runs, 0-100 scale
    risk_explanation = Column(Text, nullable=True)
    risk_breakdown = Column(JSON, default=dict) # {asset_criticality, user_privilege, threat_intel, blast_radius}
    status = Column(String(50), default="New", index=True) # New, Investigating, Awaiting Approval, Contained, Recovering, Resolved
    current_stage = Column(String(50), default="Not started", index=True) # Not started, Detection, Investigation, Risk Assessment, Response, Approval Gate, Recovery, Reporting
    assigned_analyst = Column(String(100), default="Unassigned")
    affected_assets = Column(JSON, default=list)
    indicators = Column(JSON, default=list)
    mitre_attack_tactics = Column(JSON, default=list)
    ai_investigation_summary = Column(Text, nullable=True)
    attack_vector = Column(String(200), nullable=True)
    timeline = Column(JSON, default=list)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class IncidentEvent(Base):
    __tablename__ = "incident_events"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(50), index=True, nullable=False)
    time = Column(String(20), default="") # e.g. "09:12"
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    event = Column(Text, nullable=False)
    agent = Column(String(100), default="Threat Detection Agent")
    source = Column(String(50), default="SIEM") # SIEM, EDR, IAM, CloudTrail, Threat Intel
    details = Column(JSON, default=dict)

class AgentRun(Base):
    __tablename__ = "agent_runs"

    id = Column(Integer, primary_key=True, index=True)
    run_id = Column(String(100), unique=True, index=True, nullable=False) # RUN-INC-2026-001-1
    incident_id = Column(String(50), index=True, nullable=False)
    status = Column(String(50), default="RUNNING") # RUNNING, WAITING_APPROVAL, COMPLETED, FAILED
    current_stage = Column(String(50), default="Detection")
    started_at = Column(DateTime, default=datetime.utcnow)
    triggered_by = Column(String(150), default="analyst")
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class AgentStep(Base):
    __tablename__ = "agent_steps"

    id = Column(Integer, primary_key=True, index=True)
    step_id = Column(String(100), unique=True, index=True, nullable=False)
    run_id = Column(String(100), index=True, nullable=False)
    incident_id = Column(String(50), index=True, nullable=False)
    agent_name = Column(String(100), nullable=False) # Detection, Investigation, Risk Assessment, Response, Approval Gate, Recovery, Reporting
    status = Column(String(50), default="Pending") # Pending, Running, Completed, Waiting for human, Failed
    duration_ms = Column(Integer, default=0)
    token_count = Column(Integer, default=0)
    tools_called = Column(JSON, default=list) # [{tool_name, input_summary, output_summary, duration_ms}]
    input_summary = Column(Text, nullable=True)
    output_summary = Column(Text, nullable=True)
    output_data = Column(JSON, default=dict) # Structured output payload for the UI cards
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)

class ProposedAction(Base):
    __tablename__ = "proposed_actions"

    id = Column(Integer, primary_key=True, index=True)
    action_id = Column(String(50), unique=True, index=True, nullable=False) # ACT-INC-2026-001-01
    incident_id = Column(String(50), index=True, nullable=False)
    action_title = Column(String(255), nullable=False)
    action_type = Column(String(100), nullable=False) # revoke_session, quarantine_email, block_ip, isolate_host, reset_credentials
    target = Column(String(255), nullable=False) # user account, email, IP, host
    tool_mechanism = Column(String(150), default="Via Security Orchestrator (MCP)")
    impact = Column(String(255), nullable=True)
    confidence = Column(Float, default=95.0)
    mitre_technique = Column(String(50), default="T1078") # T1078, T1566, T1486, T1071
    justification = Column(Text, nullable=True)
    status = Column(String(50), default="Pending", index=True) # Pending, Approved, Rejected, Executed, Dry-Run
    is_high_impact = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)

class ApprovalRecord(Base):
    __tablename__ = "approvals"

    id = Column(Integer, primary_key=True, index=True)
    approval_id = Column(String(50), unique=True, index=True, nullable=False)
    incident_id = Column(String(50), index=True, nullable=False)
    action_id = Column(String(50), index=True, nullable=False)
    approved_by = Column(String(150), nullable=False) # actual logged-in user
    role = Column(String(100), nullable=False)
    reason = Column(Text, nullable=True)
    is_dry_run = Column(Boolean, default=False)
    mode = Column(String(30), default="execute") # execute, dry_run, reject
    status = Column(String(50), default="APPROVED") # APPROVED, REJECTED, DRY_RUN
    timestamp = Column(DateTime, default=datetime.utcnow)

class ResponsePlan(Base):
    __tablename__ = "response_plans"

    id = Column(Integer, primary_key=True, index=True)
    plan_id = Column(String(50), unique=True, index=True, nullable=False)
    incident_id = Column(String(50), index=True, nullable=False)
    actions = Column(JSON, default=list) # [{action_id, action_type, target, justification, approved, status}]
    approval_status = Column(String(50), default="Pending Approval") # Pending Approval, Approved, Rejected, Executed
    approved_by = Column(String(100), nullable=True)
    approval_timestamp = Column(DateTime, nullable=True)
    is_dry_run = Column(Boolean, default=True)
    execution_results = Column(JSON, default=list)
    created_at = Column(DateTime, default=datetime.utcnow)

class InvestigationNote(Base):
    __tablename__ = "investigation_notes"

    id = Column(Integer, primary_key=True, index=True)
    incident_id = Column(String(50), index=True, nullable=False)
    analyst_name = Column(String(100), nullable=False)
    note_text = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)

class GeneratedReport(Base):
    __tablename__ = "generated_reports"

    id = Column(Integer, primary_key=True, index=True)
    report_id = Column(String(50), unique=True, index=True, nullable=False)
    incident_id = Column(String(50), index=True, nullable=False)
    title = Column(String(255), nullable=False)
    executive_summary = Column(Text, nullable=False)
    severity = Column(String(50), default="Critical")
    risk_score = Column(Float, default=90.0) # 0-100 scale
    verified_evidence = Column(JSON, default=list)
    ai_recommendations = Column(JSON, default=list)
    compliance_mappings = Column(JSON, default=dict)
    markdown_content = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    exported_by = Column(String(100), default="CyberShield AI")
