# CyberShield Platform Architecture (9 Layers)

CyberShield is engineered as a defense-in-depth, autonomous multi-agent Security Operations Center (SOC) platform. It orchestrates 7 specialized LangGraph agents, real-time telemetry correlation, Context-Fresh RAG, and strict Human-in-the-Loop (HITL) approval gates.

```mermaid
flowchart TD
    subgraph L1["1. Ingestion Layer"]
        SIEM["SIEM Telemetry (Splunk)"]
        EDR["EDR Sensors (CrowdStrike)"]
        IAM["Identity Provider (Okta)"]
        FW["NextGen Firewall (Palo Alto)"]
        MAIL["Email Gateway (Proofpoint)"]
    end

    subgraph L2["2. Agent Orchestration Layer (LangGraph)"]
        DET["Threat Detection Agent"]
        INV["Investigation Agent"]
        RISK["Risk Assessment Agent"]
        RESP["Response & Containment Agent"]
        REC["Recovery & Verification Agent"]
        REP["Reporting & Compliance Agent"]
        MCP_AG["MCP Tool Agent"]
    end

    subgraph L3["3. RAG & Knowledge Retrieval"]
        RAG_VEC["Vector Store (Playbooks)"]
        CFS["Context Freshness Engine (CFS)"]
    end

    subgraph L4["4. Model Context Protocol (MCP)"]
        MCP_SRV["MCP Server"]
        DRY_RUN["Dry-Run Safety Validator"]
    end

    subgraph L5["5. Decision & Governance Layer"]
        RBAC["Role-Based Access Control"]
        HITL["Human Approval Gate"]
    end

    subgraph L6["6. Persistence & State Store"]
        DB[(PostgreSQL / SQLite)]
    end

    subgraph L7["7. Audit & Compliance Layer"]
        AUDIT["Immutable Audit Trail"]
        NIST["NIST CSF v2 / ISO 27001 Dossiers"]
    end

    subgraph L8["8. Observability & Telemetry"]
        OTEL["Distributed Trace Spans"]
        METRICS["Latency, Tokens & Cost Tracking"]
    end

    subgraph L9["9. Presentation & UI Layer"]
        REACT["React 19 + TypeScript"]
        DASH["Enterprise SOC Dashboard"]
        STEPPER["Live Agent Stepper"]
        CHAT["AI Security Copilot"]
    end

    L1 --> L2
    L2 <--> L3
    L2 <--> L4
    L2 --> L5
    L5 --> L6
    L5 --> L7
    L2 --> L8
    L6 --> L9
    L8 --> L9
```

---

### Layer 1: Ingestion & Telemetry Ingestion Layer
- **Purpose**: Normalizes streaming and batch security events across diverse enterprise sensors.
- **Connectors**:
  - **Identity (Okta / Azure AD)**: Failed logins, Impossible Travel anomalies, MFA fatigue.
  - **Email (Proofpoint / Defender 365)**: Inbound phishing lures, malicious attachment hashes, lookalike sender domains.
  - **Network (Palo Alto / Fortinet)**: Outbound C2 beaconing, DNS tunneling, unusual port egress.
  - **Endpoint (CrowdStrike / Defender for Endpoint)**: Memory injection, LSASS dumping, credential harvesting tools.
- **Normalization**: Standardized into `SecurityEvent` and `ThreatAlert` schemas with normalized indicator types (`User Account`, `Email`, `IP Address`, `Host / SHA256`).

---

### Layer 2: Multi-Agent Orchestration Layer (LangGraph)
- **Engine**: StateGraph workflow state machine executing in Python 3.13.
- **7 Autonomous Agents**:
  1. **Threat Detection Agent**: Enriches raw alerts against threat intelligence feeds, evaluates IOC reputations, and initiates `INC-YYYY-NNN` investigations.
  2. **Investigation Agent**: Queries timeline telemetry, determines blast radius, and maps observed adversary techniques to MITRE ATT&CK.
  3. **Risk Assessment Agent**: Calculates an objective 0-100 risk score and derives definitive severity levels (`Low` 0-39, `Medium` 40-59, `High` 60-79, `Critical` 80-100).
  4. **Response & Containment Agent**: Generates tailored containment actions strictly derived from indicator type (e.g. revoking sessions for user accounts, quarantining phishing emails, blocking IPs on firewalls).
  5. **Recovery & Verification Agent**: Executes post-containment verification checks before declaring containment complete.
  6. **Reporting & Compliance Agent**: Synthesizes audit dossiers mapped to NIST CSF v2 and ISO 27001 standards.
  7. **MCP Tool Agent**: Handles standardized Model Context Protocol execution with dry-run verification.

---

### Layer 3: RAG & Knowledge Retrieval Layer
- **Vector Knowledge Base**: Indexes enterprise Standard Operating Procedures (SOPs), IR runbooks, NIST SP 800-61 Rev 2 guidelines, and compliance controls.
- **Context Freshness Scoring (CFS)**: Evaluates document validity dates, deprecation tags, and dynamic decay parameters to ensure outdated runbooks are never applied.
- **Uncertainty Warning Filter**: Injects confidence qualifications when knowledge freshness drops below defined thresholds.

---

### Layer 4: Model Context Protocol (MCP) Server Layer
- **Standard**: Follows Anthropic Model Context Protocol specification for tool exposure.
- **Allowlisted Security Tools**:
  - `isolate_endpoint(host_id)`: Network quarantine for compromised endpoints.
  - `block_ip_address(ip_address, direction)`: Dynamic firewall edge blocking.
  - `revoke_user_session(username, force_mfa)`: Immediate token revocation and identity lockdown.
  - `query_threat_intelligence(ioc)`: Multi-source threat reputation lookup.
- **Dry-Run Engine**: Allows analysts to preview exact API payloads and impacts prior to real execution.

---

### Layer 5: Decision & Governance Layer (Human-in-the-Loop)
- **Approval Gate**: Autonomous agents CANNOT make state-changing network or identity changes directly. High-impact actions are staged as `Pending` proposed actions (`ACT-<incident>-<n>`).
- **Username + Password Authentication & RBAC Enforcement**:
  - Operators authenticate with username and password (`POST /api/v1/auth/login`) verified against bcrypt password hashes, protected by rate limiting (15 requests/min) and 5-failure account lockout.
  - User accounts are provisioned by `scripts/seed_demo.py` and `scripts/reset_demo.py` using passwords configured in `.env`.
  - `SOC Analyst`: Triage, investigation, IOC lookup.
  - `Incident Responder`: Containment approval and mitigation execution.
  - `SecOps Manager`: Recovery sign-off, SLA governance, escalation.
  - `CISO / Administrator`: Policy configuration, user management, full enterprise control.
- **Future Work (Auth)**: Enterprise SSO (SAML 2.0 / OIDC) and hardware-backed MFA/FIDO2 are planned enhancements.

---

### Layer 6: Persistence & State Store Layer
- **Relational Store**: PostgreSQL (production) / SQLite async with zero-config local file fallback (`cybershield.db`).
- **Schema Single Source of Truth**:
  - `incidents`: Central record with unique `INC-YYYY-NNN` identifier.
  - `incident_events`: Chronological attack and agent timeline.
  - `agent_runs` & `agent_steps`: Multi-agent execution graph traces.
  - `proposed_actions` & `approval_records`: HITL approvals and verification signatures.
  - `threat_alerts` & `threat_intel_records`: Telemetry events and IOC caches.
  - `audit_logs`: Immutable security audit trail.

---

### Layer 7: Audit & Compliance Layer
- **Immutable Audit Trail**: Append-only audit table logging every human approval, agent step, authentication attempt, and tool invocation.
- **Regulatory Framework Mapping**:
  - **NIST CSF v2**: Identify (ID.AM), Protect (PR.AC), Detect (DE.AE), Respond (RS.MI), Recover (RC.RP).
  - **ISO/IEC 27001:2022**: A.5.24 Incident Management, A.5.28 Evidence Collection, A.9.4 Access Control.

---

### Layer 8: Observability & Telemetry Layer
- **Distributed Tracing**: OpenTelemetry trace spans capturing agent reasoning duration, tool execution latency, and error states.
- **Cost & Token Telemetry**: Real-time aggregation of input/output token usage, prompt costs, and inference latencies across LLM backends (Groq Qwen/Llama3, Gemini, OpenAI).

---

### Layer 9: Presentation & Generative UI Layer
- **Framework**: React 19, Vite 8, TypeScript, Tailwind CSS v4.
- **Enterprise Design System**:
  - Dark Navy palette (`#070a12`, `#0d131f`) with high-contrast WCAG AA teal (`#14b8a6`) and cyan accents.
  - Strict typography: Inter for body/headings, JetBrains Mono for system IDs and indicators.
  - Zero placeholder policy: No `/100` or raw `%` artifacts; all metrics calculated dynamically from database models.
  - Reusable unified components: `PageHeader`, `DataTable`, `StatusBadge`, `StatCard`, `ActionDrawer`, `ToastSystem`.
