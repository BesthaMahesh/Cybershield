# CyberShield Route & Frontend Contract Audit

## 1. Backend FastAPI Routes (67 routes)

| Method | Path | Auth / Dependencies |
| :--- | :--- | :--- |
| `GET` | `/api/v1/admin/users` | `get_db, role_checker(['ciso_admin'])` |
| `POST` | `/api/v1/admin/users` | `get_db, role_checker(['ciso_admin'])` |
| `GET` | `/api/v1/agents` | `get_current_user` |
| `GET` | `/api/v1/agents/scenarios` | `get_current_user` |
| `POST` | `/api/v1/agents/workflows/trigger` | `get_db, get_current_user` |
| `GET` | `/api/v1/agents/workflows/{workflow_id}` | `get_db, get_current_user` |
| `POST` | `/api/v1/agents/workflows/{workflow_id}/approve` | `get_db, get_current_user` |
| `POST` | `/api/v1/auth/login` | `<backend.app.core.rate_limit.InMemoryRateLimiter object at 0x00000296B1AD2270>, get_db` |
| `POST` | `/api/v1/auth/logout` | `get_current_user, get_db` |
| `GET` | `/api/v1/auth/me` | `get_current_user` |
| `POST` | `/api/v1/auth/register` | `get_db` |
| `GET` | `/api/v1/auth/users` | `get_db, get_current_user` |
| `PATCH` | `/api/v1/auth/users/{username}` | `get_db, get_current_user` |
| `POST` | `/api/v1/chat` | `<backend.app.core.rate_limit.InMemoryRateLimiter object at 0x00000296B1DEC190>, get_db, get_current_user_optional` |
| `GET` | `/api/v1/chat/history` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/chat/status` | `NONE` |
| `GET` | `/api/v1/dashboard/summary` | `get_db, get_current_user_optional` |
| `POST` | `/api/v1/evaluation/run` | `get_current_user` |
| `GET` | `/api/v1/evaluation/summary` | `get_current_user` |
| `POST` | `/api/v1/feedback` | `get_db, get_current_user` |
| `GET` | `/api/v1/governance/audit-events` | `get_db, get_current_user` |
| `GET` | `/api/v1/governance/policies` | `get_current_user` |
| `GET` | `/api/v1/incidents` | `get_db, get_current_user_optional` |
| `POST` | `/api/v1/incidents` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/actions/pending` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/check-duplicate` | `get_db` |
| `GET` | `/api/v1/incidents/plans/all` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/reports` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/{incident_id}` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/{incident_id}/actions` | `get_db, get_current_user_optional` |
| `POST` | `/api/v1/incidents/{incident_id}/actions/{action_id}/approve` | `get_db, get_current_user_optional` |
| `POST` | `/api/v1/incidents/{incident_id}/actions/{action_id}/reject` | `get_db, get_current_user_optional` |
| `POST` | `/api/v1/incidents/{incident_id}/generate-report` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/{incident_id}/notes` | `get_db` |
| `POST` | `/api/v1/incidents/{incident_id}/notes` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/{incident_id}/plan` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/{incident_id}/report` | `get_db, get_current_user_optional` |
| `POST` | `/api/v1/incidents/{incident_id}/run` | `get_db, get_current_user_optional` |
| `POST` | `/api/v1/incidents/{incident_id}/run-pipeline` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/{incident_id}/steps` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/incidents/{incident_id}/stream` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/integrations` | `get_current_user` |
| `POST` | `/api/v1/integrations/{connector_id}/test` | `get_current_user` |
| `GET` | `/api/v1/investigations/{incident_id}` | `get_db, get_current_user` |
| `POST` | `/api/v1/investigations/{incident_id}/analyze` | `get_db, get_current_user` |
| `GET` | `/api/v1/knowledge/documents` | `get_db, get_current_user` |
| `GET` | `/api/v1/knowledge/documents/{doc_id}` | `get_db, get_current_user` |
| `POST` | `/api/v1/knowledge/query` | `get_db, get_current_user` |
| `POST` | `/api/v1/knowledge/upload` | `get_db, get_current_user` |
| `POST` | `/api/v1/knowledge/upload-file` | `get_db, get_current_user` |
| `GET` | `/api/v1/mcp/tools` | `get_current_user` |
| `POST` | `/api/v1/mcp/tools/{name}/execute` | `get_db, get_current_user` |
| `GET` | `/api/v1/observability/health` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/observability/metrics` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/observability/traces` | `get_db, get_current_user_optional` |
| `GET` | `/api/v1/response/plan/{incident_id}` | `get_db, get_current_user` |
| `POST` | `/api/v1/response/plan/{plan_id}/approve` | `get_db, get_current_user` |
| `GET` | `/api/v1/threat-intel/history` | `get_db, get_current_user` |
| `POST` | `/api/v1/threat-intel/lookup` | `get_db, get_current_user` |
| `GET` | `/api/v1/threats` | `get_db, get_current_user` |
| `GET` | `/api/v1/threats/alerts` | `get_db, get_current_user` |
| `POST` | `/api/v1/threats/analyze` | `get_db, get_current_user` |
| `POST` | `/api/v1/threats/ingest` | `get_db, get_current_user` |
| `GET` | `/api/v1/threats/samples` | `NONE` |
| `GET` | `/api/v1/threats/{event_id}` | `get_db, get_current_user` |
| `GET` | `/health` | `NONE` |
| `GET` | `/ready` | `NONE` |

## 2. Frontend API & EventSource Calls

```text
frontend/src/features/incidents/IncidentDetailPage.tsx:103: const streamRef = useRef<EventSource | null>(null);
frontend/src/features/incidents/IncidentDetailPage.tsx:151: const es = new EventSource(`${API_ORIGIN}/api/v1/incidents/${id}/stream`);
frontend/src/services/api.ts:53: const res = await api.post('/auth/login', credentials);
frontend/src/services/api.ts:57: const res = await api.get('/auth/me');
frontend/src/services/api.ts:61: const res = await api.post('/auth/logout');
frontend/src/services/api.ts:65: const res = await api.get('/auth/users');
frontend/src/services/api.ts:69: const res = await api.patch(`/auth/users/${username}`, payload);
frontend/src/services/api.ts:76: const res = await api.get('/dashboard/summary');
frontend/src/services/api.ts:80: const res = await api.get('/dashboard/threat-trends');
frontend/src/services/api.ts:87: const res = await api.get('/threats', { params });
frontend/src/services/api.ts:91: const res = await api.get(`/threats/${id}`);
frontend/src/services/api.ts:95: const res = await api.post('/threats/analyze', { event_ids: eventIds });
frontend/src/services/api.ts:99: const res = await api.post('/threats/ingest', payload);
frontend/src/services/api.ts:103: const res = await api.get('/threats/samples');
frontend/src/services/api.ts:110: const res = await api.post('/threat-intel/lookup', {
frontend/src/services/api.ts:117: const res = await api.get('/threat-intel/history');
frontend/src/services/api.ts:124: const res = await api.get('/incidents', { params });
frontend/src/services/api.ts:139: const res = await api.post('/incidents', payload);
frontend/src/services/api.ts:143: const res = await api.get(`/incidents/${incidentId}/plan`);
frontend/src/services/api.ts:147: const res = await api.get('/incidents/plans/all');
frontend/src/services/api.ts:151: const res = await api.get(`/incidents/${id}`);
frontend/src/services/api.ts:155: const res = await api.get(`/investigations/${id}`);
frontend/src/services/api.ts:159: const res = await api.patch(`/incidents/${id}`, data);
frontend/src/services/api.ts:163: const res = await api.get(`/incidents/${incidentId}/notes`);
frontend/src/services/api.ts:167: const res = await api.post(`/incidents/${incidentId}/notes`, {
frontend/src/services/api.ts:174: const res = await api.post(`/incidents/${incidentId}/actions/${actionId}/approve?dry_run=${dryRun}`);
frontend/src/services/api.ts:178: const res = await api.post(`/incidents/${incidentId}/actions/${actionId}/reject`, { reason });
frontend/src/services/api.ts:182: const res = await api.post(`/incidents/${incidentId}/generate-report`, { title });
frontend/src/services/api.ts:186: const res = await api.get('/incidents/reports');
frontend/src/services/api.ts:190: const res = await api.get(`/incidents/${incidentId}/report`);
frontend/src/services/api.ts:194: const res = await api.get(`/incidents/${incidentId}/steps`);
frontend/src/services/api.ts:198: const res = await api.get(`/incidents/${incidentId}/actions`);
frontend/src/services/api.ts:202: const res = await api.get('/incidents/actions/pending');
frontend/src/services/api.ts:207: const res = await api.post(`/incidents/${incidentId}/run`);
frontend/src/services/api.ts:212: const res = await api.get('/incidents/check-duplicate', {
frontend/src/services/api.ts:221: const res = await api.get('/agents');
frontend/src/services/api.ts:225: const res = await api.get(`/agents/workflows/${workflowId}`);
frontend/src/services/api.ts:229: const res = await api.post(`/agents/workflows/${workflowId}/approve`, approval);
frontend/src/services/api.ts:233: const res = await api.post('/agents/workflows/trigger', payload);
frontend/src/services/api.ts:237: const res = await api.get('/agents/scenarios');
frontend/src/services/api.ts:244: const res = await api.get('/knowledge/documents', { params });
frontend/src/services/api.ts:248: const res = await api.post('/knowledge/query', queryPayload);
frontend/src/services/api.ts:252: const res = await api.post('/knowledge/upload', doc);
frontend/src/services/api.ts:256: const res = await api.post('/knowledge/upload-file', formData, {
frontend/src/services/api.ts:267: const res = await api.get('/mcp/tools');
frontend/src/services/api.ts:271: const res = await api.post(`/mcp/tools/${toolName}/execute`, {
frontend/src/services/api.ts:283: const res = await api.get('/governance/audit-events');
frontend/src/services/api.ts:287: const res = await api.get('/governance/policies');
frontend/src/services/api.ts:294: const res = await api.get('/evaluation/summary');
frontend/src/services/api.ts:298: const res = await api.post('/evaluation/run');
frontend/src/services/api.ts:305: const res = await api.get('/observability/health');
frontend/src/services/api.ts:309: const res = await api.get('/observability/traces');
frontend/src/services/api.ts:313: const res = await api.get('/observability/metrics');
frontend/src/services/api.ts:320: const res = await api.post('/chat', { message, incident_id: incidentId });
frontend/src/services/api.ts:324: const res = await api.get('/chat/status');
frontend/src/services/api.ts:331: const res = await api.get('/integrations');
frontend/src/services/api.ts:335: const res = await api.post(`/integrations/${connectorId}/test`);
frontend/src/services/api.ts:348: const res = await api.post('/feedback', feedback);
```

## 3. Identified Security & Contract Mismatches

- `POST /api/v1/auth/register` is unauthenticated and accepts arbitrary `role` (self-registration as `ciso_admin`).
- `PATCH /api/v1/auth/users/{username}` uses `get_current_user` with no admin role check (self-promotion vulnerability).
- 19 endpoints use `get_current_user_optional` (falls back to synthetic default user) and 5 routes have `NONE`/no-auth (`GET /api/v1/chat/status`, `GET /api/v1/threats/samples`, `GET /api/v1/incidents/check-duplicate`, `GET /api/v1/incidents/{incident_id}/notes`, `GET /ready`).
- Frontend `api.ts:80` calls `GET /api/v1/dashboard/threat-trends` which does not exist on backend (404).
- Frontend `IncidentDetailPage.tsx:151` uses `new EventSource(...)` which cannot send `Authorization` Bearer headers.
- Frontend `api.ts:174` passes `dry_run` as query param while `incidents.py` takes `ApprovalActionRequest` body / query param.
- Role and status casing mismatches across frontend/backend (`INCIDENT_RESPONDER` vs `incident_responder`, `Pending` vs `PENDING`).