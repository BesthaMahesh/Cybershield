from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel, Field, ConfigDict

class KnowledgeUpload(BaseModel):
    title: str
    source: str = "Internal"
    document_type: str = "policy"
    document_version: str = "1.0.0"
    content_text: str
    effective_from: Optional[datetime] = None
    effective_to: Optional[datetime] = None
    classification: str = "Internal"

class KnowledgeQueryRequest(BaseModel):
    query: str
    document_type: Optional[str] = None
    min_freshness_score: float = 0.5
    top_k: int = 5

class Citation(BaseModel):
    document_id: str
    title: str
    version: str
    source: str
    freshness_score: float
    is_stale: bool
    effective_dates: str
    snippet: str
    similarity_score: float

class KnowledgeQueryResponse(BaseModel):
    query: str
    answer: str
    confidence: float
    citations: List[Citation]
    stale_warning: Optional[str] = None

class KnowledgeDocumentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    document_id: str
    title: str
    document_version: str
    source: str
    document_type: str
    status: str
    effective_from: Optional[datetime]
    effective_to: Optional[datetime]
    last_updated_at: datetime
    freshness_score: float
    is_stale: bool
    classification: str
    summary: Optional[str]
    chunk_count: int
    created_at: datetime
