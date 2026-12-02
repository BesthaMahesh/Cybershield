from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, Float, Boolean, JSON
from backend.app.core.database import Base

class KnowledgeDocument(Base):
    __tablename__ = "knowledge_documents"

    id = Column(Integer, primary_key=True, index=True)
    document_id = Column(String(100), unique=True, index=True, nullable=False)
    title = Column(String(255), nullable=False)
    document_version = Column(String(50), default="1.0.0")
    source = Column(String(100), index=True) # NIST, MITRE, Internal Policy, Playbook, OWASP
    document_type = Column(String(100), index=True) # policy, playbook, guidance, threat_intel
    status = Column(String(50), default="Approved") # Approved, Draft, Deprecated, Expired
    effective_from = Column(DateTime, nullable=True)
    effective_to = Column(DateTime, nullable=True)
    last_updated_at = Column(DateTime, default=datetime.utcnow)
    freshness_score = Column(Float, default=1.0) # 0.0 to 1.0 based on age and validity
    is_stale = Column(Boolean, default=False)
    content_hash = Column(String(64), nullable=True)
    classification = Column(String(50), default="Internal") # Public, Internal, Confidential, Restricted
    summary = Column(Text, nullable=True)
    content_text = Column(Text, nullable=False)
    metadata_json = Column(JSON, default=dict)
    chunk_count = Column(Integer, default=0)
    created_at = Column(DateTime, default=datetime.utcnow)

