from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, JSON, Boolean
from backend.app.core.database import Base

class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(100), index=True) # AUTH_LOGIN, AUTH_SUCCESS, AUTH_FAILED, ACTION_APPROVED, ACTION_REJECTED, INCIDENT_CREATED, TOOL_CALL
    actor = Column(String(100), index=True) # actual username of logged-in user or agent
    role = Column(String(50), nullable=True)
    action = Column(String(255), nullable=False)
    resource = Column(String(200), nullable=True)
    status = Column(String(50), default="SUCCESS") # SUCCESS, FAILED, DENIED, REJECTED
    details = Column(JSON, default=dict)
    ip_address = Column(String(50), nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

class WorkflowExecution(Base):
    __tablename__ = "workflow_executions"

    id = Column(Integer, primary_key=True, index=True)
    workflow_id = Column(String(100), unique=True, index=True, nullable=False)
    incident_id = Column(String(100), index=True, nullable=True)
    current_agent = Column(String(100))
    status = Column(String(50), default="RUNNING") # RUNNING, WAITING_APPROVAL, COMPLETED, FAILED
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
    role = Column(String(20), nullable=False) # user or assistant
    content = Column(Text, nullable=False)
    tools_used = Column(JSON, default=list) # [{tool: "lookup_ioc", input: "...", output: "..."}]
    citations = Column(JSON, default=list)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
