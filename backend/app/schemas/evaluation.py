from datetime import datetime
from typing import Optional, List, Dict, Any
from pydantic import BaseModel

class ThreatDetectionMetrics(BaseModel):
    precision: Optional[float] = None
    recall: Optional[float] = None
    f1_score: Optional[float] = None
    false_positive_rate: Optional[float] = None
    false_negative_rate: Optional[float] = None
    detection_latency_ms: Optional[float] = None
    evaluated: bool = False

class RAGMetrics(BaseModel):
    context_precision: Optional[float] = None
    context_recall: Optional[float] = None
    faithfulness: Optional[float] = None
    answer_relevancy: Optional[float] = None
    stale_document_retrieval_rate: Optional[float] = None
    evaluated: bool = False

class AgentMetrics(BaseModel):
    task_completion_rate: Optional[float] = None
    tool_selection_accuracy: Optional[float] = None
    human_escalation_accuracy: Optional[float] = None
    evaluated: bool = False

class EvaluationSummary(BaseModel):
    timestamp: datetime
    benchmark_dataset: str
    threat_detection: ThreatDetectionMetrics
    rag_retrieval: RAGMetrics
    agent_orchestration: AgentMetrics
    overall_status: str # "Not Evaluated", "Evaluated - Baseline Meets Target", etc.

class SystemHealth(BaseModel):
    status: str
    uptime_seconds: float
    database: str
    vector_store: str
    redis_cache: str
    active_agents: int
    open_incidents: int

