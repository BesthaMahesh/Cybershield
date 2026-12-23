/* eslint-disable */
// AUTO-GENERATED FROM FASTAPI OPENAPI SCHEMA. DO NOT EDIT MANUALLY.
// Regenerate with: python scripts/generate_openapi_types.py

export interface components {
  schemas: {
    "AdminUserCreate": {
      email: string;
      full_name: string;
      is_active?: boolean;
      password: string;
      role?: components["schemas"]["UserRole"];
      username: string;
    };
    "AdminUserUpdate": {
      email?: string | null;
      full_name?: string | null;
      is_active?: boolean | null;
      role?: components["schemas"]["UserRole"] | null;
    };
    "AgentInfo": {
      current_task?: string | null;
      latency_ms?: number;
      name: string;
      processed_count?: number;
      role: string;
      status: string;
      success_rate?: number;
    };
    "AgentStepResponse": {
      agent_name: string;
      completed_at?: string | null;
      duration_ms?: number;
      id: number;
      incident_id: string;
      input_summary?: string | null;
      output_data?: Record<string, unknown>;
      output_summary?: string | null;
      run_id: string;
      started_at?: string | null;
      status: string;
      step_id: string;
      token_count?: number;
      tools_called?: Array<Record<string, unknown>>;
    };
    "AnalyzeThreatRequest": {
      event_ids: Array<string>;
    };
    "ApprovalActionRequest": {
      dry_run?: boolean;
      reason?: string | null;
    };
    "ApprovalRequest": {
      approved?: boolean;
      dry_run?: boolean;
      notes?: string | null;
    };
    "Body_upload_file_document_api_v1_knowledge_upload_file_post": {
      classification?: string;
      document_type?: string;
      document_version?: string;
      file: string;
      source?: string;
      title?: string | null;
    };
    "ChatMessage": {
      incident_id?: string | null;
      message: string;
      session_id?: string | null;
    };
    "ChatResponse": {
      citations: Array<Record<string, unknown>>;
      confidence?: number | null;
      intent: string;
      llm_mode?: string;
      provider?: string;
      reply: string;
      suggested_actions: Array<Record<string, string>>;
      timestamp: string;
      tools_used: Array<Record<string, unknown>>;
    };
    "Citation": {
      document_id: string;
      effective_dates: string;
      freshness_score: number;
      is_stale: boolean;
      similarity_score: number;
      snippet: string;
      source: string;
      title: string;
      version: string;
    };
    "EventIngestRequest": {
      auto_correlate?: boolean;
      events: Record<string, unknown> | Array<Record<string, unknown>>;
    };
    "EventIngestResponse": {
      ai_threat_finding?: string | null;
      correlated_alerts: Array<components["schemas"]["ThreatAlertResponse"]>;
      escalated_incident_id?: string | null;
      ingested_count: number;
      normalized_events: Array<components["schemas"]["SecurityEventResponse"]>;
      status: string;
    };
    "FeedbackSubmission": {
      feedback_notes?: string | null;
      is_positive: boolean;
      rating: number;
      target_id: string;
      target_type: string;
    };
    "GeneratedReportResponse": {
      ai_recommendations?: Array<unknown>;
      compliance_mappings?: Record<string, unknown>;
      created_at: string;
      executive_summary: string;
      exported_by?: string;
      id: number;
      incident_id: string;
      markdown_content?: string | null;
      report_id: string;
      risk_score: number;
      severity: string;
      title: string;
      verified_evidence?: Array<unknown>;
    };
    "HTTPValidationError": {
      detail?: Array<components["schemas"]["ValidationError"]>;
    };
    "IncidentCreate": {
      affected_assets?: Array<string>;
      affected_host?: string | null;
      attack_vector?: string | null;
      description?: string | null;
      indicator_type?: string | null;
      indicator_value?: string | null;
      indicators?: Array<string>;
      mitre_attack_tactics?: Array<string>;
      severity?: string | null;
      source?: string | null;
      title: string;
    };
    "IncidentResponse": {
      affected_assets?: Array<string>;
      affected_host?: string | null;
      ai_investigation_summary?: string | null;
      assigned_analyst: string;
      attack_vector?: string | null;
      created_at: string | null;
      current_stage?: string | null;
      description?: string | null;
      id: number;
      incident_id: string;
      indicator_type?: string | null;
      indicator_value?: string | null;
      indicators?: Array<string>;
      mitre_attack_tactics?: Array<string>;
      risk_breakdown?: Record<string, unknown> | null;
      risk_explanation?: string | null;
      risk_score?: number | null;
      severity?: string | null;
      source?: string | null;
      status: string;
      timeline?: Array<Record<string, unknown>>;
      title: string;
      updated_at: string | null;
    };
    "InvestigationNoteCreate": {
      note_text: string;
    };
    "InvestigationNoteResponse": {
      analyst_name: string;
      created_at: string;
      id: number;
      incident_id: string;
      note_text: string;
    };
    "KnowledgeDocumentResponse": {
      chunk_count: number;
      classification: string;
      created_at: string;
      document_id: string;
      document_type: string;
      document_version: string;
      effective_from: string | null;
      effective_to: string | null;
      freshness_score: number;
      id: number;
      is_stale: boolean;
      last_updated_at: string;
      source: string;
      status: string;
      summary: string | null;
      title: string;
    };
    "KnowledgeQueryRequest": {
      document_type?: string | null;
      min_freshness_score?: number;
      query: string;
      top_k?: number;
    };
    "KnowledgeQueryResponse": {
      answer: string;
      citations: Array<components["schemas"]["Citation"]>;
      confidence: number;
      query: string;
      stale_warning?: string | null;
    };
    "KnowledgeUpload": {
      classification?: string;
      content_text: string;
      document_type?: string;
      document_version?: string;
      effective_from?: string | null;
      effective_to?: string | null;
      source?: string;
      title: string;
    };
    "MCPToolDefinition": {
      category?: string;
      description: string;
      is_high_impact?: boolean;
      name: string;
      parameters: Record<string, unknown>;
      rate_limit_per_min?: number;
      required_role?: string;
      supports_dry_run?: boolean;
    };
    "ProposedActionResponse": {
      action_id: string;
      action_title: string;
      action_type: string;
      confidence?: number;
      created_at: string;
      id: number;
      impact?: string | null;
      incident_id: string;
      is_high_impact?: boolean;
      justification?: string | null;
      mitre_technique?: string;
      status?: string;
      target: string;
      tool_mechanism: string;
    };
    "RejectActionRequest": {
      reason?: string | null;
    };
    "ResponsePlanResponse": {
      actions: Array<Record<string, unknown>>;
      approval_status: string;
      approved_by?: string | null;
      created_at: string;
      execution_results?: Array<Record<string, unknown>>;
      incident_id: string;
      is_dry_run?: boolean;
      plan_id: string;
    };
    "SecurityEventResponse": {
      affected_asset: string | null;
      destination_ip: string | null;
      event_id: string;
      event_type: string;
      id: number;
      raw_payload: Record<string, unknown>;
      severity: string;
      source: string;
      source_ip: string | null;
      timestamp: string;
      user_identity: string | null;
    };
    "SelfProfileUpdate": {
      current_password?: string | null;
      full_name?: string | null;
      new_password?: string | null;
    };
    "ThreatAlertResponse": {
      affected_asset: string;
      alert_id: string;
      confidence: number;
      created_at: string;
      event_id: string | null;
      evidence: Array<Record<string, unknown>>;
      id: number;
      indicators: Array<string>;
      mitre_technique: string | null;
      severity: string;
      threat_type: string;
    };
    "ThreatIntelLookupRequest": {
      ioc_type: string;
      ioc_value: string;
    };
    "ThreatIntelLookupResponse": {
      asn?: string | null;
      confidence_score: number;
      country?: string | null;
      created_at: string;
      details?: Record<string, unknown>;
      id?: number | null;
      ioc_type: string;
      ioc_value: string;
      malware_family?: string | null;
      mitre_techniques?: Array<string>;
      queried_by: string;
      reputation: string;
      threat_actor?: string | null;
    };
    "Token": {
      access_token: string;
      token_type?: string;
      user: components["schemas"]["UserResponse"];
    };
    "ToolExecuteRequest": {
      approval_token?: string | null;
      arguments?: Record<string, unknown>;
      dry_run?: boolean;
      tool_name: string;
    };
    "ToolExecuteResponse": {
      audit_id: string;
      dry_run: boolean;
      execution_time_ms: number;
      result: unknown;
      status: string;
      timestamp: string;
      tool_name: string;
    };
    "TriggerWorkflowRequest": {
      event_ids?: Array<string> | null;
      incident_id?: string | null;
      scenario_type?: string | null;
    };
    "UserCreate": {
      email: string;
      full_name: string;
      password: string;
      username: string;
    };
    "UserLogin": {
      password: string;
      username: string;
    };
    "UserResponse": {
      created_at: string;
      email: string;
      full_name: string;
      id: number;
      is_active: boolean;
      last_login?: string | null;
      role: components["schemas"]["UserRole"];
      username: string;
    };
    "UserRole": "ciso_admin" | "soc_analyst" | "incident_responder" | "security_manager" | "ciso";
    "ValidationError": {
      loc: Array<string | number>;
      msg: string;
      type: string;
    };
    "WorkflowApprovalRequest": {
      analyst_comments?: string | null;
      approved: boolean;
      override_actions?: Array<Record<string, unknown>> | null;
    };
  };
}

export interface paths {
  "/api/v1/admin/users": {
    get: { operationId: "list_users_api_v1_admin_users_get" };
    post: { operationId: "create_user_by_admin_api_v1_admin_users_post" };
  };
  "/api/v1/agents": {
    get: { operationId: "list_agents_api_v1_agents_get" };
  };
  "/api/v1/agents/scenarios": {
    get: { operationId: "list_scenarios_api_v1_agents_scenarios_get" };
  };
  "/api/v1/agents/workflows/trigger": {
    post: { operationId: "trigger_new_workflow_api_v1_agents_workflows_trigger_post" };
  };
  "/api/v1/agents/workflows/{workflow_id}": {
    get: { operationId: "get_workflow_api_v1_agents_workflows__workflow_id__get" };
  };
  "/api/v1/agents/workflows/{workflow_id}/approve": {
    post: { operationId: "approve_workflow_api_v1_agents_workflows__workflow_id__approve_post" };
  };
  "/api/v1/auth/login": {
    post: { operationId: "login_api_v1_auth_login_post" };
  };
  "/api/v1/auth/logout": {
    post: { operationId: "logout_api_v1_auth_logout_post" };
  };
  "/api/v1/auth/me": {
    get: { operationId: "get_me_api_v1_auth_me_get" };
    patch: { operationId: "update_own_profile_api_v1_auth_me_patch" };
  };
  "/api/v1/auth/register": {
    post: { operationId: "register_api_v1_auth_register_post" };
  };
  "/api/v1/auth/users": {
    get: { operationId: "list_users_api_v1_auth_users_get" };
  };
  "/api/v1/auth/users/{username}": {
    patch: { operationId: "update_user_api_v1_auth_users__username__patch" };
  };
  "/api/v1/chat": {
    post: { operationId: "chat_with_assistant_api_v1_chat_post" };
  };
  "/api/v1/chat/history": {
    get: { operationId: "get_chat_history_api_v1_chat_history_get" };
  };
  "/api/v1/chat/status": {
    get: { operationId: "get_chat_status_api_v1_chat_status_get" };
  };
  "/api/v1/dashboard/summary": {
    get: { operationId: "get_dashboard_summary_api_v1_dashboard_summary_get" };
  };
  "/api/v1/evaluation/run": {
    post: { operationId: "run_evaluation_api_v1_evaluation_run_post" };
  };
  "/api/v1/evaluation/summary": {
    get: { operationId: "get_evaluation_summary_api_v1_evaluation_summary_get" };
  };
  "/api/v1/feedback": {
    post: { operationId: "submit_human_feedback_api_v1_feedback_post" };
  };
  "/api/v1/governance/audit-events": {
    get: { operationId: "list_audit_events_api_v1_governance_audit_events_get" };
  };
  "/api/v1/governance/policies": {
    get: { operationId: "list_governance_policies_api_v1_governance_policies_get" };
  };
  "/api/v1/incidents": {
    get: { operationId: "list_incidents_api_v1_incidents_get" };
    post: { operationId: "create_incident_api_v1_incidents_post" };
  };
  "/api/v1/incidents/actions/pending": {
    get: { operationId: "list_pending_actions_api_v1_incidents_actions_pending_get" };
  };
  "/api/v1/incidents/check-duplicate": {
    get: { operationId: "check_duplicate_incident_api_v1_incidents_check_duplicate_get" };
  };
  "/api/v1/incidents/plans/all": {
    get: { operationId: "list_all_response_plans_api_v1_incidents_plans_all_get" };
  };
  "/api/v1/incidents/reports": {
    get: { operationId: "list_reports_api_v1_incidents_reports_get" };
  };
  "/api/v1/incidents/{incident_id}": {
    get: { operationId: "get_incident_api_v1_incidents__incident_id__get" };
  };
  "/api/v1/incidents/{incident_id}/actions": {
    get: { operationId: "get_incident_actions_api_v1_incidents__incident_id__actions_get" };
  };
  "/api/v1/incidents/{incident_id}/actions/{action_id}/approve": {
    post: { operationId: "approve_incident_action_api_v1_incidents__incident_id__actions__action_id__approve_post" };
  };
  "/api/v1/incidents/{incident_id}/actions/{action_id}/reject": {
    post: { operationId: "reject_incident_action_api_v1_incidents__incident_id__actions__action_id__reject_post" };
  };
  "/api/v1/incidents/{incident_id}/generate-report": {
    post: { operationId: "generate_incident_report_api_v1_incidents__incident_id__generate_report_post" };
  };
  "/api/v1/incidents/{incident_id}/notes": {
    get: { operationId: "get_notes_api_v1_incidents__incident_id__notes_get" };
    post: { operationId: "add_note_api_v1_incidents__incident_id__notes_post" };
  };
  "/api/v1/incidents/{incident_id}/plan": {
    get: { operationId: "get_incident_plan_api_v1_incidents__incident_id__plan_get" };
  };
  "/api/v1/incidents/{incident_id}/report": {
    get: { operationId: "get_incident_report_api_v1_incidents__incident_id__report_get" };
  };
  "/api/v1/incidents/{incident_id}/run": {
    post: { operationId: "run_incident_pipeline_api_v1_incidents__incident_id__run_post" };
  };
  "/api/v1/incidents/{incident_id}/run-pipeline": {
    post: { operationId: "trigger_incident_pipeline_api_v1_incidents__incident_id__run_pipeline_post" };
  };
  "/api/v1/incidents/{incident_id}/steps": {
    get: { operationId: "get_incident_steps_api_v1_incidents__incident_id__steps_get" };
  };
  "/api/v1/incidents/{incident_id}/stream": {
    get: { operationId: "stream_incident_execution_api_v1_incidents__incident_id__stream_get" };
  };
  "/api/v1/integrations": {
    get: { operationId: "list_integrations_api_v1_integrations_get" };
  };
  "/api/v1/integrations/{connector_id}/test": {
    post: { operationId: "test_integration_connector_api_v1_integrations__connector_id__test_post" };
  };
  "/api/v1/investigations/{incident_id}": {
    get: { operationId: "get_investigation_details_api_v1_investigations__incident_id__get" };
  };
  "/api/v1/investigations/{incident_id}/analyze": {
    post: { operationId: "trigger_investigation_analysis_api_v1_investigations__incident_id__analyze_post" };
  };
  "/api/v1/knowledge/documents": {
    get: { operationId: "list_documents_api_v1_knowledge_documents_get" };
  };
  "/api/v1/knowledge/documents/{doc_id}": {
    get: { operationId: "get_document_api_v1_knowledge_documents__doc_id__get" };
  };
  "/api/v1/knowledge/query": {
    post: { operationId: "query_knowledge_api_v1_knowledge_query_post" };
  };
  "/api/v1/knowledge/upload": {
    post: { operationId: "upload_document_api_v1_knowledge_upload_post" };
  };
  "/api/v1/knowledge/upload-file": {
    post: { operationId: "upload_file_document_api_v1_knowledge_upload_file_post" };
  };
  "/api/v1/mcp/tools": {
    get: { operationId: "list_tools_api_v1_mcp_tools_get" };
  };
  "/api/v1/mcp/tools/{name}/execute": {
    post: { operationId: "execute_tool_api_v1_mcp_tools__name__execute_post" };
  };
  "/api/v1/observability/health": {
    get: { operationId: "get_system_health_api_v1_observability_health_get" };
  };
  "/api/v1/observability/metrics": {
    get: { operationId: "get_observability_metrics_api_v1_observability_metrics_get" };
  };
  "/api/v1/observability/traces": {
    get: { operationId: "get_traces_api_v1_observability_traces_get" };
  };
  "/api/v1/response/plan/{incident_id}": {
    get: { operationId: "get_response_plan_api_v1_response_plan__incident_id__get" };
  };
  "/api/v1/response/plan/{plan_id}/approve": {
    post: { operationId: "approve_response_plan_api_v1_response_plan__plan_id__approve_post" };
  };
  "/api/v1/threat-intel/history": {
    get: { operationId: "get_lookup_history_api_v1_threat_intel_history_get" };
  };
  "/api/v1/threat-intel/lookup": {
    post: { operationId: "lookup_indicator_api_v1_threat_intel_lookup_post" };
  };
  "/api/v1/threats": {
    get: { operationId: "list_threats_api_v1_threats_get" };
  };
  "/api/v1/threats/alerts": {
    get: { operationId: "list_alerts_api_v1_threats_alerts_get" };
  };
  "/api/v1/threats/analyze": {
    post: { operationId: "analyze_events_api_v1_threats_analyze_post" };
  };
  "/api/v1/threats/ingest": {
    post: { operationId: "ingest_security_events_api_v1_threats_ingest_post" };
  };
  "/api/v1/threats/samples": {
    get: { operationId: "get_sample_events_api_v1_threats_samples_get" };
  };
  "/api/v1/threats/{event_id}": {
    get: { operationId: "get_threat_event_api_v1_threats__event_id__get" };
  };
  "/health": {
    get: { operationId: "health_check_health_get" };
  };
  "/ready": {
    get: { operationId: "ready_check_ready_get" };
  };
}

export type Schema<K extends keyof components['schemas']> = components['schemas'][K];
export type ApiPath = keyof paths;
