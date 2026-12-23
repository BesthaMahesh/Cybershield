import type { components, paths, Schema, ApiPath } from './openapi.generated';

export type { components, paths, Schema, ApiPath };

export type UserRole = Schema<'UserRole'> | string;
export type User = Schema<'UserResponse'>;
export type LoginCredentials = Schema<'UserLogin'>;
export type TokenResponse = Schema<'Token'>;

export type SecurityEvent = Schema<'SecurityEventResponse'>;
export type ThreatAlert = Schema<'ThreatAlertResponse'>;

export type Incident = Omit<Schema<'IncidentResponse'>, 'timeline' | 'risk_breakdown' | 'severity'> & {
  severity: string;
  threat_actor?: string | null;
  risk_breakdown?: Record<string, number> | null;
  timeline?: Array<{ time?: string; timestamp: string; event: string; agent?: string }>;
};

export type ProposedAction = Schema<'ProposedActionResponse'>;

export interface ApprovalRecord {
  id: number;
  approval_id: string;
  incident_id: string;
  action_id: string;
  approved_by: string;
  role: string;
  reason?: string | null;
  is_dry_run: boolean;
  mode?: string;
  status: string;
  timestamp: string;
}

export type AgentStep = Schema<'AgentStepResponse'>;
export type AgentInfo = Schema<'AgentInfo'>;

export type MCPTool = Schema<'MCPToolDefinition'> & {
  server_name?: string;
  requires_approval?: boolean;
  parameters_schema?: Record<string, any>;
};

export type MCPExecuteRequest = Schema<'ToolExecuteRequest'>;
export type MCPExecuteResponse = Schema<'ToolExecuteResponse'>;
export type InvestigationNote = Schema<'InvestigationNoteResponse'> & {
  author?: string;
};

export type KnowledgeDocument = Schema<'KnowledgeDocumentResponse'> & {
  content_summary?: string;
  content?: string;
  metadata?: Record<string, any>;
};

export type RAGCitation = Schema<'KnowledgeQueryResponse'>['citations'][number];
export type RAGQueryResponse = Schema<'KnowledgeQueryResponse'> & {
  total_candidates_evaluated?: number;
  stale_filtered_count?: number;
};

export type ThreatIntelLookupResponse = Partial<Schema<'ThreatIntelLookupResponse'>> & {
  ioc_type: string;
  ioc_value: string;
  reputation_score?: number;
  threat_verdict?: string;
  confidence?: number;
  actor?: string;
  asn_owner?: string;
  enrichment?: Record<string, any>;
  cached?: boolean;
};

export interface ThreatIntelRecord {
  id: number;
  ioc_type: string;
  ioc_value: string;
  reputation?: string;
  confidence_score?: number;
  reputation_score?: number;
  threat_verdict?: string;
  threat_actor?: string;
  actor?: string;
  malware_family?: string;
  mitre_techniques: string[];
  asn?: string;
  asn_owner?: string;
  country?: string;
  details?: Record<string, any>;
  raw_enrichment?: Record<string, any>;
  created_at: string;
}

export type GeneratedReport = Schema<'GeneratedReportResponse'> & {
  attack_summary?: string;
  actions_taken?: Array<Record<string, any>>;
  timeline?: Array<Record<string, any>>;
  recommendations?: Array<Record<string, any>>;
  compliance_tags?: string[];
};

export type EventIngestResponse = Schema<'EventIngestResponse'> & {
  message?: string;
  event_id?: string;
  normalized_event?: Record<string, any>;
  generated_alerts?: Array<Record<string, any>>;
  auto_escalated_incident_id?: string;
};

export interface WorkflowState {
  workflow_id: string;
  incident_id?: string | null;
  current_agent: string;
  status: string;
  requires_approval: boolean;
  approval_details?: Record<string, any>;
  steps?: Array<{
    agent: string;
    action: string;
    status: string;
    duration_ms: number;
  }>;
  created_at?: string;
  updated_at?: string;
}

export interface EvaluationSummary {
  timestamp: string;
  benchmark_dataset: string;
  overall_status: string;
  run_id?: string | null;
  dataset_hash?: string | null;
  dataset_size?: number;
  history?: Array<Record<string, any>>;
  threat_detection: {
    evaluated: boolean;
    precision?: number | null;
    recall?: number | null;
    f1_score?: number | null;
    false_positive_rate?: number | null;
    false_negative_rate?: number | null;
    detection_latency_ms?: number | null;
  };
  rag_retrieval: {
    evaluated: boolean;
    context_precision?: number | null;
    context_recall?: number | null;
    faithfulness?: number | null;
    answer_relevancy?: number | null;
    stale_document_retrieval_rate?: number | null;
  };
  agent_orchestration?: {
    evaluated: boolean;
    task_completion_rate?: number | null;
    tool_selection_accuracy?: number | null;
    human_escalation_accuracy?: number | null;
    severity_accuracy?: number | null;
    mitre_accuracy?: number | null;
    action_correctness?: number | null;
  };
  [key: string]: any;
}

export interface Scenario {
  id: string;
  name: string;
  description: string;
  target_asset: string;
  ip: string;
  mitre_tactic: string;
}

export interface SampleSecurityEvent {
  label: string;
  description?: string;
  source?: string;
  event_type?: string;
  severity?: string;
  event?: Record<string, any>;
  [key: string]: any;
}

export interface DashboardSummary {
  metrics: Record<string, any>;
  pending_actions?: any[];
  agents_live?: any[];
  severity_distribution: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  };
  recent_alerts: Array<Record<string, any>>;
  [key: string]: any;
}
