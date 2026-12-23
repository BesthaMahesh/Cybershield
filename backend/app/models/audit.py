from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, Boolean
from backend.app.core.database import Base


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(100), index=True)
    actor = Column(String(100), index=True)
    role = Column(String(50), nullable=True)
    action = Column(String(255), nullable=False)
    resource = Column(String(200), nullable=True)
    status = Column(String(50), default="SUCCESS")
    details = Column(JSON, default=dict)
    ip_address = Column(String(50), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)


class GuardrailEvent(Base):
    __tablename__ = "guardrail_events"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    check_name = Column(String(100), nullable=False, index=True)  # prompt_injection, pii_secret_mask, target_protection
    verdict = Column(String(30), nullable=False, index=True)  # ALLOW, BLOCK, MASK
    input_hash = Column(String(64), nullable=False)
    username = Column(String(100), nullable=False, index=True)
    details = Column(JSON, default=dict)


class MCPUsedToken(Base):
    __tablename__ = "mcp_used_tokens"

    id = Column(Integer, primary_key=True, index=True)
    jti = Column(String(64), unique=True, index=True, nullable=False)
    action_id = Column(String(50), index=True, nullable=False)
    tool_name = Column(String(100), nullable=False)
    actor = Column(String(100), nullable=False)
    used_at = Column(DateTime, default=datetime.utcnow, index=True)


class WorkflowExecution(Base):
    __tablename__ = "workflow_executions"

    id = Column(Integer, primary_key=True, index=True)
    workflow_id = Column(String(100), unique=True, index=True, nullable=False)
    incident_id = Column(String(100), index=True, nullable=True)
    current_agent = Column(String(100))
    status = Column(String(50), default="RUNNING")
    requires_approval = Column(Boolean, default=False)
    approval_details = Column(JSON, default=dict)
    state_snapshot = Column(JSON, default=dict)
    steps_log = Column(JSON, default=list)
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


class ChatConversation(Base):
    __tablename__ = "chat_conversations"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(100), index=True, nullable=False)
    username = Column(String(100), index=True, nullable=False)
    incident_id = Column(String(50), index=True, nullable=True)
    role = Column(String(20), nullable=False)
    content = Column(Text, nullable=False)
    tools_used = Column(JSON, default=list)
    citations = Column(JSON, default=list)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
