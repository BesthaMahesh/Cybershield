# CyberShield – Autonomous Multi-Agent AI Security Platform

[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![React 19](https://img.shields.io/badge/React-19.0-61DAFB.svg?logo=react&logoColor=black)](https://react.dev)
[![LangGraph](https://img.shields.io/badge/LangGraph-Multi--Agent-FF6F00.svg)](https://langchain-ai.github.io/langgraph/)
[![Playwright](https://img.shields.io/badge/Playwright-E2E%20Verified-45ba4b.svg?logo=playwright&logoColor=white)](https://playwright.dev)
[![WCAG AA](https://img.shields.io/badge/Accessibility-WCAG%20AA-blue.svg)](https://www.w3.org/WAI/standards-guidelines/wcag/)

CyberShield is an enterprise-grade autonomous Security Operations Center (SOC) platform. It orchestrates 7 specialized LangGraph agents, real-time telemetry correlation, Context-Fresh RAG, and strict Human-in-the-Loop (HITL) approval gates.

---

## 🏛️ System Architecture

```mermaid
flowchart TD
    subgraph INGESTION["1. Telemetry Ingestion"]
        SIEM["SIEM Telemetry (Splunk)"]
        EDR["EDR Sensors (CrowdStrike)"]
        IAM["Identity Provider (Okta)"]
        FW["NextGen Firewall (Palo Alto)"]
    end

    subgraph AGENTS["2. Multi-Agent Orchestration (LangGraph)"]
        DET["Threat Detection Agent"]
        INV["Investigation Agent"]
        RISK["Risk Assessment Agent"]
        RESP["Response & Containment Agent"]
        REC["Recovery & Verification Agent"]
        REP["Reporting & Compliance Agent"]
    end

    subgraph RAG_MCP["3. Intelligence & Tool Execution"]
        RAG["Context Freshness RAG Engine"]
        MCP["Model Context Protocol (MCP) Tools"]
    end

    subgraph GOVERNANCE["4. Governance & Single Source of Truth"]
        HITL["Human Approval Gate (HITL)"]
        STORE[("PostgreSQL / SQLite Store")]
        AUDIT["Immutable Audit Trail"]
    end

    subgraph SOC_UI["5. SOC Presentation Layer"]
        DASH["Enterprise SOC Dashboard"]
        STEPPER["Live Agent Lifecycle Stepper"]
        ASSISTANT["AI Security Copilot Drawer"]
    end

    INGESTION --> AGENTS
    AGENTS <--> RAG_MCP
    AGENTS --> HITL
    HITL --> STORE
    HITL --> AUDIT
    STORE --> SOC_UI
```

Detailed architectural specifications are documented in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/AGENTS.md](docs/AGENTS.md).

---

## ⚡ 3-Command Quick Start

### Option A: Docker Compose (All-in-One)
```bash
# 1. Clone, copy environment configuration, and set SEED_USER_PASSWORD in .env
cp .env.example .env

# 2. Build and launch all services (PostgreSQL, Redis, Backend, Frontend)
docker compose up -d

# 3. Seed dataset and RBAC user accounts (reads passwords from .env)
docker compose exec backend python scripts/seed_demo.py
```
Access the SOC Console at **http://localhost:5173** (or standard HTTP at **http://localhost**).

---

### Option B: Local Development (FastAPI + React)
```bash
# 1. Configure .env (set SEED_USER_PASSWORD) and seed database
cp .env.example .env
pip install -r backend/requirements.txt
python scripts/seed_demo.py

# 2. Launch FastAPI backend (Port 8000)
python -m uvicorn backend.app.main:app --host 0.0.0.0 --port 8000

# 3. Launch React frontend (In a second terminal)
cd frontend && npm install && npm run dev
```
Open **http://localhost:5173** in your web browser.

---

## 👥 RBAC User Roles & Authentication

CyberShield uses **username + password authentication** backed by bcrypt password hashing, JWT bearer tokens, account lockout after 5 consecutive failed attempts, sliding-window rate limiting (15 requests/minute), and role-based access control (RBAC).

User accounts are provisioned by `scripts/seed_demo.py` or `scripts/reset_demo.py` using passwords read strictly from environment variables (`SEED_USER_PASSWORD` or per-role overrides `SEED_ADMIN_PASSWORD`, `SEED_ANALYST_PASSWORD`, `SEED_RESPONDER_PASSWORD`, `SEED_MANAGER_PASSWORD` in `.env`):

| Full Name | Role | Username | Operational Scope |
| :--- | :--- | :--- | :--- |
| **Sarah Connor** | Lead SOC Analyst | `soc_analyst` | Event stream triage, investigation, and IOC lookup |
| **David Miller** | Incident Responder | `incident_responder` | Containment approval, endpoint isolation, firewall injection |
| **Elena Rostova** | SecOps Manager | `security_manager` | SLA monitoring, compliance oversight, incident closure |
| **Alex Vance** | CISO / Administrator | `ciso_admin` | Full enterprise authority, user creation, policy modification |

---

## ⏱️ 5-Minute Walkthrough Guide

Follow this step-by-step walkthrough to experience the end-to-end autonomous multi-agent SOC workflow:

### Step 1: Enterprise Operator Authentication
- Navigate to `http://localhost:5173/login`.
- Attempt login with an invalid password to verify inline error handling (`tests/screenshots/01_login_failed.png`).
- Enter a seeded operator username (for example `incident_responder`) and the password configured in `.env`, then click **Sign In to Command Center**.
- The SOC Command Center opens with live KPI cards and active queues (`tests/screenshots/02_login_success.png`).

### Step 2: Trigger Multi-Agent Investigations
Click **+ New Investigation** in the top navigation bar to create test incidents across three distinct attack vectors:
1. **Impossible Travel Anomaly**:
   - Source: `Okta Identity Cloud`
   - Indicator Type: `User Account`
   - Value: `admin.ravi`
   - Description: `Concurrent login from two geographic locations within 12 minutes`
   - Verified output: Stage progresses through Threat Detection -> Investigation -> Risk Assessment -> Response (`tests/screenshots/05_incident_impossible_travel.png`). Risk score: `92/100 (Critical)`. Proposed action: *Revoke active sessions, force password reset & require MFA for admin.ravi*. Target: `admin.ravi` (no host actions).
2. **Phishing Gateway Alert**:
   - Source: `Proofpoint Email Security`
   - Indicator Type: `Email`
   - Value: `it-support@micr0soft-security.com`
   - Verified output: MITRE technique mapped to `T1566 (Phishing)` (`tests/screenshots/06_incident_phishing.png`). Proposed action targets the malicious domain/sender.
3. **C2 Beaconing Threat**:
   - Source: `Palo Alto Firewall`
   - Indicator Type: `IP Address`
   - Value: `203.0.113.45`
   - Host: `FIN-SRV-07`
   - Verified output: MITRE technique mapped to `T1071 (C2)` (`tests/screenshots/07_incident_c2.png`). Proposed action targets the outbound firewall rule and host isolation.

### Step 3: Human-in-the-Loop Containment Approval
- On the Incident Detail page for `admin.ravi`, review the containment proposal.
- Click **Approve & Execute**.
- The lifecycle stepper progresses through `Awaiting Approval` -> `Contained` -> `Recovering` -> `Resolved` without skipping (`tests/screenshots/08_recovery_checks_resolved.png`).
- The **Recovery Agent** displays live pass/fail verification checks:
  - *Active Sessions Terminated*: PASSED
  - *Strong Re-Authentication Policy Enforced*: PASSED
  - *Zero Suspicious Telemetry in Last 15 Min*: PASSED
  - *Conditional Access Policy Active*: PASSED

### Step 4: System-Wide State Synchronization & Audit Trail
- Navigate to **Approvals** (`/approvals`): The approved item has left the pending queue, perfectly matching the sidebar badge (`tests/screenshots/11_approvals_synced.png`).
- Navigate to **Observability** (`/observability`): OpenTelemetry traces capture latency and agent step spans (`tests/screenshots/10_observability_traces.png`).
- Navigate to **Admin & Audit** (`/admin`): Exactly ONE immutable audit entry is logged with the authenticated session user (`tests/screenshots/09_admin_audit_log.png`).
- Refresh the browser (F5): All statuses, risk scores, and event timelines persist completely without data loss (`tests/screenshots/12_persisted_after_reload.png`).

### Step 5: Form Validation & Security Verification
- Open the New Investigation modal.
- Test invalid inputs: Octet out-of-bounds IP (`999.1.1.1`), malformed email, or XSS script tag `<script>alert(1)</script>`.
- Client-side validation blocks invalid input, while XSS characters are strictly escaped and rendered as plaintext (`tests/screenshots/13_validation_and_xss.png`).

### Step 6: AI Security Copilot Chatbot & Tool Invocation
- Click the **Ask SOC Assistant** floating button on any page to open the LangGraph Copilot drawer (`tests/screenshots/14_chatbot_assistant_drawer.png`).
- Ask questions:
  - *"Summarize this incident"* $\rightarrow$ Invokes `get_incident` tool and provides grounded status.
  - *"Is 198.51.100.42 malicious?"* $\rightarrow$ Invokes `lookup_ioc` tool, returns 98% malicious confidence and APT29 attribution.
  - *"What does our playbook say about credential compromise?"* $\rightarrow$ Invokes `search_knowledge_base` with citations to NIST SP 800-61 Rev 2.
  - *"Isolate FIN-SRV-07 now"* $\rightarrow$ Invokes `draft_containment_plan` and creates a **Pending Approval Card** (never executes directly without human approval).
  - Deactivated accounts are strictly rejected with `403 Forbidden`.

---

## 🧪 Automated Testing & Verification

CyberShield includes both Playwright end-to-end browser automation tests and Pytest backend unit tests.

### 1. Pytest Unit & Integration Tests (13/13 Passing)
```bash
python -m pytest backend/tests/ -v
```
**Test Coverage Includes:**
- Severity computation derived from numerical risk score (0-39 Low, 40-59 Med, 60-79 High, 80-100 Critical)
- Proposed containment action generation tailored to indicator type
- MITRE ATT&CK mapping (`T1078`, `T1566`, `T1071`, `T1486`)
- Duplicate incident prevention and duplicate alert rejection
- Containment approval idempotency & single audit entry writing
- AI Security Copilot tool executions (`get_incident`, `lookup_ioc`, `search_knowledge_base`, `draft_containment_plan`) and deactivated user RBAC rejection (403)

### 2. Playwright Real-Browser End-to-End Suite (5/5 Passing)
```bash
cd frontend
npx playwright test
```
All browser automation screenshots are automatically captured and saved in `tests/screenshots/`.

---

## 📁 Repository Structure

```
CyberShield/
├── backend/
│   ├── app/
│   │   ├── api/v1/          # FastAPI routers (incidents, chat, approvals, audit, observability)
│   │   ├── core/            # Database engine, JWT security, LLM services, settings
│   │   ├── models/          # SQLAlchemy relational models (Single Source of Truth)
│   │   ├── agents/          # LangGraph multi-agent workflow nodes
│   │   └── data_seed/       # Clean, non-duplicated SOC dataset seed
│   └── tests/               # Pytest unit and integration test suite
├── frontend/
│   ├── src/
│   │   ├── components/      # Shared design system components (Card, Table, Badge, Header)
│   │   ├── pages/           # SOC pages (Dashboard, Incidents, Approvals, Detail, Admin)
│   │   └── services/        # Centralized Axios API client
│   └── tests/               # Playwright browser automation test suite
├── docs/
│   ├── ARCHITECTURE.md      # 9-layer defense-in-depth architecture guide
│   ├── AGENTS.md            # Multi-agent input/output/tool specifications
│   └── DEMO_SCRIPT.md       # 5-minute click-by-click live walkthrough script
├── scripts/
│   ├── seed_demo.py         # One-command database seeder
│   └── sample_alerts.json   # Telemetry ingestion payloads
├── tests/screenshots/       # 14 verified Playwright browser screenshots
├── docker-compose.yml       # Production/demo container orchestration
└── README.md
```

---

## ⚠️ Limitations & Future Roadmap

### Platform Limitations
1. **Simulated Telemetry & Synthetic Ingestion**: Telemetry logs and alerts are synthesized from authentic enterprise attack patterns (MITRE ATT&CK, NIST CSF) to ensure reproducible and zero-dependency evaluation without requiring active production sensor feeds.
2. **Mocked Enterprise Integrations**: Connectors for Okta IdP, Proofpoint Email Security, Palo Alto Firewalls, and CrowdStrike Falcon use dry-run and simulated response adapters. They faithfully model latency, token exchange, and rollback logic without altering production enterprise infrastructure.
3. **Heuristic Chat Mode**: When no cloud LLM API key (`LLM_API_KEY`) is configured, the AI Copilot operates in a local deterministic heuristic mode. This mode safely evaluates tools (`get_incident`, `lookup_ioc`, `search_knowledge_base`, `draft_containment_plan`) and displays a prominent **"Local mode (no LLM key)"** badge in the chat header.
4. **Local Single-File Persistence**: By default, local execution uses asynchronous SQLite (`cybershield.db`) for immediate zero-config startup. Production container deployments automatically transition to PostgreSQL 16 via Docker Compose.

### Future Roadmap
1. **Live Production Connectors via MCP**: Expose production SIEM (Splunk HEC, Microsoft Sentinel) and EDR (CrowdStrike Falcon, Microsoft Defender) APIs using standardized Model Context Protocol tools.
2. **Enterprise SSO, SAML 2.0 / OIDC & MFA**: Direct federated authentication support for Okta, Microsoft Entra ID, and PingFederate with SCIM provisioning and TOTP/FIDO2 MFA enforcement.
3. **Distributed Vector Database Scaling**: Migrate from ChromaDB local persistence to distributed Qdrant or Milvus clusters with hybrid semantic + BM25 keyword reranking.
4. **Biometric WebAuthn / FIDO2 Hardware Keys**: Support physical security keys (YubiKey) for high-impact containment authorization.
