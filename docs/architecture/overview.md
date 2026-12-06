# CyberShield Architecture & Engineering Specification

## 1. Executive Architecture Overview
**CyberShield** is an autonomous multi-agent AI security operations and incident response platform. It combines autonomous detection and cross-telemetry correlation with human-in-the-loop oversight for high-impact containment.

### 9 Core Architectural Layers
1. **Layer 1: User & Experience Layer**: React 19, Vite, TypeScript, Tailwind CSS, Lucide icons, and Recharts. Role-based navigation for SOC Analyst, Incident Responder, SecOps Manager, and CISO.
2. **Layer 2: Orchestration & Control Plane**: LangGraph state graph coordinating 6 specialized agents with typed state, state checkpointing, and conditional human authorization gates.
3. **Layer 3: Knowledge & Context Freshness RAG**: Version-aware metadata, expiration date filtering, source reliability scoring, and stale document mitigation before semantic ranking.
4. **Layer 4: Core Security Intelligence**: Six specialized agents (Threat Detection, Investigation, Risk Assessment, Response, Recovery, Reporting & Compliance).
5. **Layer 5: Tools & Integrations (MCP)**: Model Context Protocol server exposing allowlisted security tools with parameter validation, rate limits, dry-run simulation, and audit trails.
6. **Layer 6: Observability & Monitoring**: OpenTelemetry distributed tracing spans, latency profiling, LLM token expenditure tracking, and cost modeling.
7. **Layer 7: Governance, Security & Trust**: JWT auth, bcrypt password hashing, RBAC enforcement, OWASP prompt injection guardrails, and deterministic traceability between verified evidence and AI interpretations.
8. **Layer 8: Data & Storage Layer**: Relational persistence (PostgreSQL / SQLite fallback), Redis caching, and vector indexing.
9. **Layer 9: Model Evaluation & Benchmarks**: Ground truth evaluation on labeled datasets (CICIDS-2018, BETH, MITRE) displaying "Not Evaluated" when unverified rather than fabricated percentages.

---

## 2. RBAC Operator Roles
User accounts are seeded via `scripts/seed_demo.py` using passwords configured in `.env` (`SEED_USER_PASSWORD` or per-role overrides). Authentication uses username + password with bcrypt verification and JWT bearer tokens (MFA/SSO is planned under Future Work).

| Role | Username | Operational Scope |
| :--- | :--- | :--- |
| **SOC Analyst** | `soc_analyst` | Event stream triage, investigation, and IOC lookup |
| **Incident Responder** | `incident_responder` | Containment approval, endpoint isolation, firewall injection |
| **Security Manager** | `security_manager` | SLAs, incident closure, policy compliance |
| **CISO / Admin** | `ciso_admin` | Full administrative access, user creation, policy modification |

