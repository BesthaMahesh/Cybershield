# CyberShield Role-Based Access Control (RBAC) Permission Matrix

Every API route in CyberShield uses default-deny enforcement: startup fails if any non-public route omits an explicit `require_roles(...)` permission dependency.

Public exceptions (only):
- `POST /api/v1/auth/login`
- `GET /health`

## Roles

| Capability / Route Group | `soc_analyst` | `incident_responder` | `security_manager` | `ciso_admin` |
| :--- | :---: | :---: | :---: | :---: |
| Profile (`/auth/me`, `/auth/logout`), `/ready` | Allow | Allow | Allow | Allow |
| Dashboard, Threats, Threat Intel, Investigations, Observability, Chat, Evaluations Summary, Agents Read | Allow | Allow | Allow | Allow |
| Incidents View, Create (`POST /incidents`), Run Pipeline, Notes, Generate Report | Allow | Allow | Allow | Allow |
| Approval Gate Dry-Run (`dry_run=true`) & Low Blast Radius | Allow | Allow | Allow | Allow |
| User/Email/IP Containment Approval (`revoke_session`, `quarantine_email`, `block_ip`) & Action Reject | **403** | Allow | Allow | Allow |
| Critical Blast Radius Containment Approval (`isolate_host`, `block_subnet`), Workflow Approve | **403** | **403** | Allow | Allow |
| View Audit Log (`GET /governance/audit-events`) | **403** | **403** | Allow | Allow |
| Manage Playbooks / Upload Knowledge (`POST /knowledge/upload`, `/knowledge/upload-file`) | **403** | **403** | Allow | Allow |
| User Management (`/admin/users`, `/auth/register`, `/auth/users*`) | **403** | **403** | **403** | Allow |
| Integrations (`GET /integrations`, `POST /integrations/{id}/test`) | **403** | **403** | **403** | Allow |
| Evaluation Runs (`POST /evaluation/run`) | **403** | **403** | **403** | Allow |
| Feedback (`POST /feedback`) & Guardrail Policies (`GET /governance/policies`) | Allow | Allow | Allow | Allow |
