export type UserRole = 'ciso_admin' | 'soc_analyst' | 'incident_responder' | 'security_manager' | 'ciso' | 'admin' | string;

export interface User {
  id: number;
  email: string;
  username: string;
  full_name: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  last_login?: string;
}

export interface SecurityEvent {
  id: number;
  event_id: string;
  source: string;
  event_type: string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  source_ip?: string;
  destination_ip?: string;
  affected_asset?: string;
  user_identity?: string;
  raw_payload: Record<string, any>;
  timestamp: string;
}

export interface ThreatAlert {
  id: number;
  alert_id: string;
  event_id?: string;
  threat_type: string;
  affected_asset: string;
  indicators: string[];
  severity: 'Critical' | 'High' | 'Medium' | 'Low';
  confidence: number;
  evidence: Array<{ source: string; detail: string }>;
  mitre_technique?: string;
  created_at: string;
}

export interface Incident {
  id: number;
  incident_id: string;
  title: string;
  description?: string;
  source?: string;
  indicator_type?: string;
  indicator_value?: string;
  affected_host?: string;
  current_stage?: string;
  status: 'New' | 'Investigating' | 'Containment' | 'Contained' | 'Recovery' | 'Resolved' | 'Closed' | string;
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | string;
  assigned_analyst: string;
  risk_score?: number | null;
  risk_explanation?: string;
  risk_breakdown?: Record<string, any>;
  affected_assets: string[];
  indicators: string[];
  threat_actor?: string;
  mitre_attack_tactics: string[];
  ai_investigation_summary?: string;
  attack_vector?: string;
  timeline: Array<{ timestamp: string; event: string; agent: string }>;
  created_at: string;
  updated_at: string;
}

export interface AgentInfo {
  name: string;
  role: string;
  status: 'Active' | 'Idle' | 'Awaiting Approval' | 'Error';
  current_task?: string;
  processed_count: number;
  success_rate: number;
  latency_ms: number;
}

export interface WorkflowState {
  workflow_id: string;
  incident_id?: string;
  current_agent: string;
  status: 'RUNNING' | 'WAITING_APPROVAL' | 'COMPLETED' | 'REJECTED' | 'FAILED' | string;
  requires_approval: boolean;
  approval_details: Record<string, any>;
  steps: Array<{
    agent: string;
    action: string;
    status: string;
    duration_ms: number;
  }>;
  created_at: string;
  updated_at: string;
}

export interface KnowledgeDocument {
  id: number;
  document_id: string;
  title: string;
  document_version: string;
  source: string;
  document_type: string;
  status: string;
  effective_from?: string;
  effective_to?: string;
  last_updated_at: string;
  freshness_score: number;
  is_stale: boolean;
  classification: string;
  summary?: string;
  content_summary?: string;
  content_text?: string;
  content?: string;
  metadata?: Record<string, any>;
  chunk_count: number;
  created_at: string;
}

export interface RAGCitation {
  document_id: string;
  title: string;
  version: string;
  source: string;
  freshness_score: number;
  is_stale: boolean;
  effective_dates: string;
  snippet: string;
  similarity_score?: number;
  composite_score?: number;
}

export interface RAGQueryResponse {
  query: string;
  answer: string;
  confidence: number;
  citations: RAGCitation[];
  stale_warning?: string;
  total_candidates_evaluated: number;
  stale_filtered_count: number;
}

export interface MCPTool {
  name: string;
  description: string;
  parameters?: Record<string, any>;
  parameters_schema?: Record<string, any>;
  required_role?: string;
  server_name?: string;
  requires_approval?: boolean;
  is_high_impact: boolean;
  rate_limit_per_min?: number;
  supports_dry_run?: boolean;
  category?: string;
}

export interface EvaluationSummary {
  timestamp: string;
  benchmark_dataset: string;
  overall_status: string;
  threat_detection: {
    evaluated: boolean;
    precision?: number;
    recall?: number;
    f1_score?: number;
    false_positive_rate?: number;
    false_negative_rate?: number;
    detection_latency_ms?: number;
  };
  rag_retrieval: {
    evaluated: boolean;
    context_precision?: number;
    context_recall?: number;
    faithfulness?: number;
    answer_relevancy?: number;
    precision_at_k?: number;
    context_relevance?: number;
    stale_document_leakage_rate?: number;
    stale_document_retrieval_rate?: number;
  };
  agent_orchestration?: {
    evaluated: boolean;
    task_completion_rate?: number;
    tool_selection_accuracy?: number;
    human_escalation_accuracy?: number;
  };
  agent_execution?: {
    task_completion_rate?: number;
    tool_selection_accuracy?: number;
    human_approval_compliance?: number;
    containment_accuracy?: number;
    [key: string]: any;
  };
  [key: string]: any;
}

export interface InvestigationNote {
  id: number;
  incident_id: string;
  author: string;
  note_text: string;
  created_at: string;
}

export interface ThreatIntelRecord {
  id: number;
  ioc_type: string;
  ioc_value: string;
  reputation_score: number;
  threat_verdict: string;
  actor?: string;
  malware_family?: string;
  mitre_techniques: string[];
  asn_owner?: string;
  raw_enrichment?: Record<string, any>;
  created_at: string;
}

export interface ThreatIntelLookupResponse {
  ioc_type: string;
  ioc_value: string;
  reputation_score: number;
  threat_verdict: string;
  confidence: number;
  actor?: string;
  malware_family?: string;
  mitre_techniques: string[];
  asn_owner?: string;
  enrichment: Record<string, any>;
  cached: boolean;
}

export interface GeneratedReport {
  id: number;
  report_id: string;
  incident_id: string;
  title: string;
  executive_summary: string;
  severity?: string;
  risk_score?: number;
  attack_summary?: string;
  actions_taken?: Array<Record<string, any>>;
  timeline?: Array<Record<string, any>>;
  verified_evidence?: Array<Record<string, any>>;
  ai_recommendations?: Array<Record<string, any>>;
  recommendations?: Array<Record<string, any>>;
  compliance_tags?: string[];
  compliance_mappings?: Record<string, any>;
  created_at: string;
  exported_by?: string;
}

export interface Scenario {
  id: string;
  name: string;
  description: string;
  target_asset: string;
  ip: string;
  mitre_tactic: string;
}

export interface EventIngestResponse {
  message: string;
  event_id: string;
  normalized_event: Record<string, any>;
  generated_alerts: Array<Record<string, any>>;
  auto_escalated_incident_id?: string;
}

export interface SampleSecurityEvent {
  label: string;
  description: string;
  event: Record<string, any>;
}

export interface DashboardSummary {
  metrics: {
    total_threats_detected: number;
    active_incidents: number;
    open_incidents?: number;
    critical_incidents: number;
    high_incidents?: number;
    resolved_incidents: number;
    mean_time_to_detect_min: number;
    mean_time_to_respond_min: number;
    autonomous_mitigation_rate: number;
    human_approvals_pending: number;
    human_approved_count?: number;
    auto_resolved_pct?: number;
    [key: string]: any;
  };
  pending_actions?: any[];
  agents_live?: any[];
  severity_distribution: {
    Critical: number;
    High: number;
    Medium: number;
    Low: number;
  };
  top_attacks: Array<{ name: string; count: number; severity: string }>;
  recent_alerts: Array<{
    alert_id: string;
    threat_type: string;
    affected_asset: string;
    severity: string;
    confidence: number;
    mitre_technique?: string;
    timestamp: string;
  }>;
  active_workflow?: {
    workflow_id: string;
    incident_id: string;
    current_agent: string;
    status: string;
    requires_approval: boolean;
    steps_count: number;
  };
  system_health: {
    orchestrator_status: string;
    vector_rag_status: string;
    mcp_server_status: string;
    database_status: string;
    model_version: string;
  };
}
