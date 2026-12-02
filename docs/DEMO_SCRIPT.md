# CyberShield 5-Minute SOC Demo Script

This script is designed for live presentations, executive briefings, and automated evaluation runs. It demonstrates autonomous multi-agent incident response with strict Human-in-the-Loop (HITL) governance.

---

## ⏱️ Timeline Overview

| Timestamp | Phase | Focus |
| :--- | :--- | :--- |
| **00:00 – 00:45** | Step 1: Authentication & RBAC | Sign in as David Miller (`incident_responder`) with Step-Up MFA |
| **00:45 – 01:30** | Step 2: Trigger Investigation | Ingest Okta Impossible Travel alert for `admin.ravi` |
| **01:30 – 02:30** | Step 3: Multi-Agent Pipeline | Observe Detection $\rightarrow$ Investigation $\rightarrow$ Risk $\rightarrow$ Response |
| **02:30 – 03:30** | Step 4: Containment Approval | Review indicator-tailored action & watch Recovery Agent checks |
| **03:30 – 04:15** | Step 5: Post-Incident Reporting | Examine generated NIST CSF v2 dossier & compliance metrics |
| **04:15 – 04:45** | Step 6: AI Security Copilot | Ask questions & verify guardrails (no direct execution from chat) |
| **04:45 – 05:00** | Step 7: Audit & Observability | Inspect immutable audit log and OpenTelemetry execution spans |

---

## 🎬 Step-by-Step Walkthrough

### Step 1: Authentication & Step-Up MFA (00:00 – 00:45)
1. **Navigate to**: `http://localhost:5173/login`
2. **Demo Persona**: Click the **David Miller (Incident Responder)** card.
   - *Notice:* The Demo Mode banner confirms seeded persona mode. Toggling Demo Mode to OFF hides personas for clean enterprise SSO simulation.
3. **Step-Up Verification**:
   - Check the **Require Step-Up MFA** checkbox.
   - Click **Sign In to Command Center**.
   - In the 6-digit challenge prompt, enter: `123456`
   - Click **Verify & Enter**.
4. **Key Talking Point**:
   > *"CyberShield enforces zero-trust role-based access control with step-up MFA for privileged incident response personnel."*

---

### Step 2: Trigger Investigation (00:45 – 01:30)
1. On the **Incident Command Center** dashboard, observe the dynamic KPI cards (`Open Incidents`, `MTTD: 4.2m`, `MTTR: 18.5m`, `Human-in-the-Loop: 100%`).
2. Click **+ New Investigation** in the top navigation bar.
3. Fill the investigation modal:
   - **Incident Title**: `Impossible Travel Anomaly detected for admin.ravi`
   - **Incident Description**: `Simultaneous logins detected from San Francisco and Moscow within 12 minutes`
   - **Detection Source**: Select `Identity`
   - **Indicator Type**: Select `User Account` (notice host actions are disabled)
   - **Indicator Value**: `admin.ravi`
   - **Affected Host**: Leave blank (no host compromised)
4. Click **Create Investigation**.
5. **Key Talking Point**:
   > *"Unlike generic playbooks that default to isolating hosts, CyberShield links detection source and indicator type to ensure containment actions target the exact entity at risk."*

---

### Step 3: Multi-Agent Execution Lifecycle (01:30 – 02:30)
1. You are automatically routed to `/incidents/INC-2026-NNN`.
2. Watch the live **Multi-Agent Lifecycle Stepper**:
   - **Threat Detection Agent**: Enriches the Okta alert against internal threat intelligence (`threat_intel_records`).
   - **Investigation Agent**: Correlates authentication logs into a chronological timeline and maps tactics to MITRE ATT&CK `T1078 (Valid Accounts)`.
   - **Risk Assessment Agent**: Computes normalized risk score (`92/100`) and assigns severity `Critical`. *(No 'Auto-calculate' label).*
   - **Response Agent**: Halts at `Awaiting Approval`.
3. Review the **Proposed Containment Action**:
   - **Title**: `Revoke active sessions, force password reset and require MFA for admin.ravi`
   - **Target**: `admin.ravi` (User Account)
   - **Host Actions**: Zero (no host actions because no host was affected).
4. **Key Talking Point**:
   > *"The AI agents synthesize the blast radius and propose granular containment, but cannot execute disruptive changes without human authorization."*

---

### Step 4: Human-in-the-Loop Containment & Recovery (02:30 – 03:30)
1. In the **Proposed Containment Action** card, click **Approve & Execute**.
2. Observe the real-time stage progression:
   - `Awaiting Approval` $\rightarrow$ `Contained` $\rightarrow$ `Recovering` $\rightarrow$ `Resolved`.
3. Inspect the **Recovery Agent Post-Containment Verification Checks**:
   - ✅ `Active Sessions Terminated`: Verified 0 active OAuth tokens
   - ✅ `MFA Challenge Enforced`: Step-up challenge active on IdP
   - ✅ `Zero Suspicious Telemetry in Last 15 Min`: Stream analysis clear
   - ✅ `Conditional Access Policy Active`: Geographic blocking rule committed
4. **Key Talking Point**:
   > *"Containment isn't complete when an API returns 200. The Recovery Agent performs automated health checks to verify the adversary is genuinely locked out."*

---

### Step 5: Post-Incident Reporting (03:30 – 04:15)
1. Scroll down to the **Incident Dossier & Reporting** section.
2. View the generated compliance report:
   - Executive Summary & Root Cause Analysis
   - MITRE ATT&CK technique breakdown (`T1078.004`)
   - Compliance control mappings: **NIST CSF v2 (PR.AC, RS.MI, RC.RP)** and **ISO 27001 (A.5.24)**
3. Click **Export Dossier** to preview JSON/PDF format.

---

### Step 6: AI Security Copilot Chatbot (04:15 – 04:45)
1. Click the floating **Ask SOC Assistant** button at the bottom-right corner.
2. Notice the chat header badge:
   - In local mode: `Local mode (no LLM key)`
   - With API key: `LLM: GROQ` (or `OPENAI` / `GEMINI`)
3. Try sample queries:
   - Ask: `Summarize this incident`
     - *Response:* Grounded summary referencing `INC-2026-NNN`, `admin.ravi`, and `Resolved` status using `get_incident`.
   - Ask: `What does our playbook say about credential compromise?`
     - *Response:* NIST SP 800-61 Rev 2 guidance with document citations using `search_knowledge_base`.
   - Ask: `Isolate FIN-SRV-07 now`
     - *Response:* Enforces Autonomous Guardrails §4.2: drafts action `ACT-...` and links to the **Approval Card**—**refusing direct execution from chat**.
4. **Key Talking Point**:
   > *"The chatbot acts as a copilot, not a rogue actor. It can draft proposals and look up intelligence, but destructive commands always route through governance gates."*

---

### Step 7: Audit Trail & Observability (04:45 – 05:00)
1. Navigate to **Admin & Audit** (`/admin`):
   - Locate the top log entry: `ACTION_APPROVED`
   - Actor: `incident_responder` (David Miller)
   - Status: `SUCCESS`
   - Verifies exactly **ONE** immutable audit record was written.
2. Navigate to **Observability** (`/observability`):
   - Review the OpenTelemetry distributed trace spans for `threat_detection_agent`, `investigation_agent`, and `recovery_agent`.
   - Observe real-time token counts, latency graphs, and agent execution times.
3. Refresh the browser (`F5`):
   - Return to `/incidents` or Dashboard.
   - All incident states, scores, and timelines persist completely without data loss.

---

## 🎯 Wrap-Up Summary
- **Single Source of Truth**: All pages read from the same SQLite/PostgreSQL store.
- **Enterprise Design System**: Dark Navy WCAG AA compliant theme with zero placeholder artifacts.
- **Strict Governance**: Autonomous multi-agent pipeline with human approval gates.
