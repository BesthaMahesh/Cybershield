import axios from 'axios';
import {
  DashboardSummary,
  SecurityEvent,
  Incident,
  AgentInfo,
  WorkflowState,
  KnowledgeDocument,
  RAGQueryResponse,
  MCPTool,
  EvaluationSummary,
  User,
  InvestigationNote,
  ThreatIntelRecord,
  ThreatIntelLookupResponse,
  GeneratedReport,
  Scenario,
  EventIngestResponse,
  SampleSecurityEvent,
} from '../types';

export const API_ORIGIN = (import.meta.env.VITE_API_URL || '').replace(/\/+$/, '');

const api = axios.create({
  baseURL: `${API_ORIGIN}/api/v1`,
  headers: {
    'Content-Type': 'application/json',
  },
});

api.interceptors.request.use((config) => {
  const token = localStorage.getItem('cybershield_token');
  if (token && config.headers) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

export function formatApiError(error: any): string {
  const status = error?.response?.status;
  const detail = error?.response?.data?.detail;
  if (status === 401) {
    return 'Session expired or invalid credentials. Please sign in again.';
  }
  if (status === 403) {
    return typeof detail === 'string' && detail
      ? `You don't have permission: ${detail}`
      : "You don't have permission to perform this action.";
  }
  if (status === 409) {
    return typeof detail === 'string' && detail
      ? `State conflict: ${detail}`
      : 'Action conflicts with current resource state.';
  }
  if (status === 422) {
    if (Array.isArray(detail)) {
      const fields = detail
        .map((d: any) => `${Array.isArray(d.loc) ? d.loc.slice(1).join('.') : 'field'}: ${d.msg}`)
        .join('; ');
      return fields || 'Validation failed for submitted fields.';
    }
    return typeof detail === 'string' && detail ? detail : 'Validation failed for submitted fields.';
  }
  if (status === 429) {
    return 'Too many requests. Please wait a moment and try again.';
  }
  if (status >= 500) {
    return 'Server error occurred. Please check system health or retry shortly.';
  }
  return typeof detail === 'string' && detail ? detail : error?.message || 'Unexpected request error.';
}

api.interceptors.response.use(
  (response) => response,
  (error) => {
    const status = error?.response?.status;
    error.userMessage = formatApiError(error);
    if (status === 401) {
      localStorage.removeItem('cybershield_token');
      if (!window.location.pathname.includes('/login')) {
        window.location.assign('/login');
      }
    }
    return Promise.reject(error);
  }
);

export const authApi = {
  login: async (credentials: { username: string; password: string }) => {
    const res = await api.post('/auth/login', credentials);
    return res.data;
  },
  getMe: async (): Promise<User> => {
    const res = await api.get('/auth/me');
    return res.data;
  },
  logout: async () => {
    const res = await api.post('/auth/logout');
    return res.data;
  },
  listUsers: async (): Promise<User[]> => {
    const res = await api.get('/auth/users');
    return res.data;
  },
  updateUser: async (username: string, payload: { full_name?: string; email?: string; role?: string; is_active?: boolean }) => {
    const res = await api.patch(`/auth/users/${username}`, payload);
    return res.data;
  },
};

export const dashboardApi = {
  getSummary: async (): Promise<DashboardSummary> => {
    const res = await api.get('/dashboard/summary');
    return res.data;
  },
};

export const threatsApi = {
  listThreats: async (params?: { severity?: string; source?: string; search?: string }): Promise<SecurityEvent[]> => {
    const res = await api.get('/threats', { params });
    return res.data;
  },
  getThreat: async (id: string): Promise<SecurityEvent> => {
    const res = await api.get(`/threats/${id}`);
    return res.data;
  },
  analyzeThreats: async (eventIds: string[]) => {
    const res = await api.post('/threats/analyze', { event_ids: eventIds });
    return res.data;
  },
  ingestEvent: async (payload: { raw_event: Record<string, any>; auto_escalate?: boolean }): Promise<EventIngestResponse> => {
    const res = await api.post('/threats/ingest', payload);
    return res.data;
  },
  getSamples: async (): Promise<SampleSecurityEvent[]> => {
    const res = await api.get('/threats/samples');
    return res.data;
  },
};

export const threatIntelApi = {
  lookup: async (iocType: string, iocValue: string): Promise<ThreatIntelLookupResponse> => {
    const res = await api.post('/threat-intel/lookup', {
      ioc_type: iocType,
      ioc_value: iocValue,
    });
    return res.data;
  },
  getHistory: async (): Promise<ThreatIntelRecord[]> => {
    const res = await api.get('/threat-intel/history');
    return res.data;
  },
};

export const incidentsApi = {
  listIncidents: async (params?: { status?: string; severity?: string }): Promise<Incident[]> => {
    const res = await api.get('/incidents', { params });
    return res.data;
  },
  createIncident: async (payload: {
    title: string;
    description?: string;
    severity?: string;
    source?: string;
    indicator_type?: string;
    indicator_value?: string;
    affected_host?: string;
    affected_assets?: string[];
    indicators?: string[];
    [key: string]: any;
  }): Promise<Incident> => {
    const res = await api.post('/incidents', payload);
    return res.data;
  },
  getIncidentPlan: async (incidentId: string) => {
    const res = await api.get(`/incidents/${incidentId}/plan`);
    return res.data;
  },
  listAllPlans: async () => {
    const res = await api.get('/incidents/plans/all');
    return res.data;
  },
  getIncident: async (id: string): Promise<Incident> => {
    const res = await api.get(`/incidents/${id}`);
    return res.data;
  },
  getInvestigationDetails: async (id: string) => {
    const res = await api.get(`/investigations/${id}`);
    return res.data;
  },
  getNotes: async (incidentId: string): Promise<InvestigationNote[]> => {
    const res = await api.get(`/incidents/${incidentId}/notes`);
    return res.data;
  },
  addNote: async (incidentId: string, noteText: string, author?: string): Promise<InvestigationNote> => {
    const res = await api.post(`/incidents/${incidentId}/notes`, {
      note_text: noteText,
      author: author || 'SOC Analyst',
    });
    return res.data;
  },
  approveAction: async (incidentId: string, actionId: string, dryRun: boolean = false, reason?: string) => {
    const res = await api.post(`/incidents/${incidentId}/actions/${actionId}/approve`, {
      dry_run: dryRun,
      reason: reason || (dryRun ? 'Dry-run simulation requested by operator' : 'Approved by authorized analyst'),
    });
    return res.data;
  },
  rejectAction: async (incidentId: string, actionId: string, reason?: string) => {
    const res = await api.post(`/incidents/${incidentId}/actions/${actionId}/reject`, { reason });
    return res.data;
  },
  generateReport: async (incidentId: string, title?: string): Promise<GeneratedReport> => {
    const res = await api.post(`/incidents/${incidentId}/generate-report`, { title });
    return res.data;
  },
  getReports: async (): Promise<GeneratedReport[]> => {
    const res = await api.get('/incidents/reports');
    return res.data;
  },
  getReport: async (incidentId: string): Promise<GeneratedReport> => {
    const res = await api.get(`/incidents/${incidentId}/report`);
    return res.data;
  },
  getAgentSteps: async (incidentId: string) => {
    const res = await api.get(`/incidents/${incidentId}/steps`);
    return res.data;
  },
  getProposedActions: async (incidentId: string) => {
    const res = await api.get(`/incidents/${incidentId}/actions`);
    return res.data;
  },
  getPendingActions: async () => {
    const res = await api.get('/incidents/actions/pending');
    return res.data;
  },
  runPipeline: async (incidentId: string) => {
    console.log('[DEBUG] api.runPipeline called for:', incidentId);
    const res = await api.post(`/incidents/${incidentId}/run`);
    console.log('[DEBUG] api.runPipeline response status:', res.status);
    return res.data;
  },
  checkDuplicate: async (indicatorValue: string, title?: string) => {
    const res = await api.get('/incidents/check-duplicate', {
      params: { indicator: indicatorValue, title: title || '' },
    });
    return res.data;
  },
};

export const agentsApi = {
  listAgents: async (): Promise<AgentInfo[]> => {
    const res = await api.get('/agents');
    return res.data;
  },
  getWorkflow: async (workflowId: string): Promise<WorkflowState> => {
    const res = await api.get(`/agents/workflows/${workflowId}`);
    return res.data;
  },
  approveWorkflow: async (workflowId: string, approval: { approved: boolean; analyst_comments?: string }) => {
    const res = await api.post(`/agents/workflows/${workflowId}/approve`, approval);
    return res.data;
  },
  triggerWorkflow: async (payload: { scenario_type?: string; incident_id?: string }) => {
    const res = await api.post('/agents/workflows/trigger', payload);
    return res.data;
  },
  listScenarios: async (): Promise<Scenario[]> => {
    const res = await api.get('/agents/scenarios');
    return res.data;
  },
};

export const knowledgeApi = {
  listDocuments: async (params?: { document_type?: string; status?: string }): Promise<KnowledgeDocument[]> => {
    const res = await api.get('/knowledge/documents', { params });
    return res.data;
  },
  queryRAG: async (queryPayload: { query: string; document_type?: string; min_freshness_score?: number }): Promise<RAGQueryResponse> => {
    const res = await api.post('/knowledge/query', queryPayload);
    return res.data;
  },
  uploadDocument: async (doc: Partial<KnowledgeDocument>): Promise<KnowledgeDocument> => {
    const res = await api.post('/knowledge/upload', doc);
    return res.data;
  },
  uploadFile: async (formData: FormData): Promise<KnowledgeDocument> => {
    const res = await api.post('/knowledge/upload-file', formData, {
      headers: {
        'Content-Type': 'multipart/form-data',
      },
    });
    return res.data;
  },
};

export const mcpApi = {
  listTools: async (): Promise<MCPTool[]> => {
    const res = await api.get('/mcp/tools');
    return res.data;
  },
  executeTool: async (toolName: string, argumentsPayload: Record<string, any>, dryRun = true, approvalToken?: string) => {
    const res = await api.post(`/mcp/tools/${toolName}/execute`, {
      tool_name: toolName,
      arguments: argumentsPayload,
      dry_run: dryRun,
      approval_token: dryRun ? undefined : approvalToken,
    });
    return res.data;
  },
};

export const governanceApi = {
  listAuditEvents: async () => {
    const res = await api.get('/governance/audit-events');
    return res.data;
  },
  listPolicies: async () => {
    const res = await api.get('/governance/policies');
    return res.data;
  },
};

export const evaluationApi = {
  getSummary: async (): Promise<EvaluationSummary> => {
    const res = await api.get('/evaluation/summary');
    return res.data;
  },
  runBenchmark: async (): Promise<EvaluationSummary> => {
    const res = await api.post('/evaluation/run');
    return res.data;
  },
};

export const observabilityApi = {
  getHealth: async () => {
    const res = await api.get('/observability/health');
    return res.data;
  },
  getTraces: async (filters?: { incident_id?: string; agent?: string; model?: string; status?: string }) => {
    const res = await api.get('/observability/traces', { params: filters });
    return res.data;
  },
  getMetrics: async () => {
    const res = await api.get('/observability/metrics');
    return res.data;
  },
};

export const chatApi = {
  sendMessage: async (message: string, incidentId?: string) => {
    const res = await api.post('/chat', { message, incident_id: incidentId });
    return res.data;
  },
  getStatus: async () => {
    const res = await api.get('/chat/status');
    return res.data;
  },
};

export const integrationsApi = {
  listConnectors: async () => {
    const res = await api.get('/integrations');
    return res.data;
  },
  testConnector: async (connectorId: string) => {
    const res = await api.post(`/integrations/${connectorId}/test`);
    return res.data;
  },
};

export const feedbackApi = {
  submitFeedback: async (feedback: {
    target_type: string;
    target_id: string;
    is_positive: boolean;
    rating: number;
    feedback_notes?: string;
  }) => {
    const res = await api.post('/feedback', feedback);
    return res.data;
  },
};

export default api;
