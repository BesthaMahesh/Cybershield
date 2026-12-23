# CyberShield Multi-Agent Specification

CyberShield coordinates 7 specialized agents organized into an autonomous LangGraph state machine with strict human-in-the-loop gates.

```mermaid
flowchart LR
    A["Threat Detection Agent"] --> B["Investigation Agent"]
    B --> C["Risk Assessment Agent"]
    C --> D["Response Agent"]
    D -->|"Awaiting Approval (HITL)"| E["Human Operator Approval"]
    E --> F["Recovery Agent (Verification Checks)"]
    F --> G["Reporting Agent (NIST/ISO Dossier)"]
```

---

## 1. Threat Detection Agent (`threat_detection_agent`)

- **Role**: Ingests raw telemetry alerts, evaluates indicators of compromise against intelligence feeds, deduplicates incoming telemetry, and initializes formal incident cases.
- **Inputs**:
  - Raw `SecurityEvent` or alert JSON payload (source, indicator type, raw indicator value, timestamp).
- **Tools**:
  - `lookup_ioc`: Checks internal threat intelligence database (`threat_intel_records`) for known threat actor signatures, reputation, and confidence scores.
  - `deduplicate_alert`: Queries active incidents to prevent re-opening identical active tickets.
  - `create_incident`: Registers a new `INC-YYYY-NNN` record in SQLite/PostgreSQL with status `Investigating`.
- **Outputs**:
  - Populated incident profile with initial telemetry classification, assigned analyst, and source attribution.
  - Stage advance to `Investigation`.

---

## 2. Investigation Agent (`investigation_agent`)

- **Role**: Reconstructs the end-to-end adversary attack timeline, identifies affected entity blast radius, and maps tactics and techniques to the MITRE ATT&CK framework.
- **Inputs**:
  - Incident ID (`INC-YYYY-NNN`), indicator type, indicator value, affected host/user.
- **Tools**:
  - `get_timeline`: Retrieves chronological telemetry events correlated across identity, network, and endpoint logs.
  - `mitre_mapper`: Maps observed indicators to MITRE tactics:
    - User Account / Impossible Travel -> `T1078 (Valid Accounts)`
    - Phishing Email / Suspicious Attachment -> `T1566 (Phishing)`
    - IP / C2 Beaconing -> `T1071 (Application Layer Protocol - C2)`
    - Ransomware / Host Volume Encryption -> `T1486 (Data Encrypted for Impact)`
- **Outputs**:
  - Correlated attack timeline with micro-timestamps and source tags.
  - Structured list of verified MITRE ATT&CK techniques.
  - Blast radius assessment (e.g. affected active sessions, lateral movement candidates).

---

## 3. Risk Assessment Agent (`risk_assessment_agent`)

- **Role**: Deterministically computes an objective 0–100 risk score from stored database data (`asset_criticality + user_privilege + threat_intel + blast_radius`, each weighted 0–25; defaulting to low baseline when inputs are `Unknown`). The LLM generates explanation rationale text only.
- **Inputs**: Stored `Incident`, `ThreatIntelRecord`, and related `SecurityEvent` counts.
- **Formulas & Ranges**:
  - **Risk Score**: Deterministic sum 0 to 100.
  - **Derived Severity Levels**:
    - `0 - 39`: **Low**
    - `40 - 59`: **Medium**
    - `60 - 79`: **High**
    - `80 - 100`: **Critical**
- **Outputs**:
  - Numerical `risk_score`, `risk_breakdown`, `risk_explanation`, derived `severity`, and `mode` (`llm` | `heuristic`).

---

## 4. Response & Containment Agent (`response_agent`)

- **Role**: Synthesizes granular, indicator-tailored containment action proposals.
- **Safety Rule**: **Never executes destructive actions directly.** Every containment action is staged as `Pending` with unique ID `ACT-<incident>-<n>`.
- **Target Derivation Matrix**:
  | Indicator Type | Example Value | Proposed Action Title | Target Entity | MITRE Technique |
  | :--- | :--- | :--- | :--- | :--- |
  | **User Account** | `admin.ravi` | Revoke active sessions, force password reset & require strong re-authentication | `admin.ravi` (User) | `T1078` |
  | **Email** | `it-support@micr0soft-security.com` | Quarantine inbound messages & block sender domain | `micr0soft-security.com` (Domain) | `T1566` |
  | **IP Address** | `203.0.113.45` | Block malicious outbound IP at edge firewalls | `203.0.113.45` (Firewall Rule) | `T1071` |
  | **Host / SHA256** | `FIN-SRV-07` | Isolate compromised host from corporate LAN | `FIN-SRV-07` (Host EDR) | `T1059` |
- **Outputs**:
  - Populated `proposed_actions` records in state store.
  - Incident status updated to `Awaiting Approval`.
  - Notification to SOC approvals queue.

---

## 5. Recovery & Verification Agent (`recovery_agent`)

- **Role**: Triggered immediately upon affirmative human approval. Executes real verification health checks to confirm threat containment before declaring recovery complete.
- **Inputs**:
  - Approved action ID, target entity, incident identifier.
- **Automated Verification Checks**:
  1. `Active Sessions Terminated`: Verifies Okta/IdP token revocation cache confirms 0 active sessions.
  2. `Strong Re-Authentication Enforced`: Validates step-up security challenge policy is enforced for the principal.
  3. `Zero Suspicious Telemetry in Last 15 Minutes`: Analyzes stream logs for recurrence.
  4. `Conditional Access Policy Active`: Ensures IP or geo-blocking rule is committed at the gateway.
- **Outputs**:
  - Pass/Fail verification check results displayed dynamically on the Incident Detail page.
  - Incident stage transitions: `Contained` -> `Recovering` -> `Resolved`.
  - Single immutable audit log record created with authorized session user as actor.

---

## 6. Reporting & Compliance Agent (`reporting_agent`)

- **Role**: Synthesizes regulatory dossiers and post-incident review documents once the incident reaches `Resolved`.
- **Framework Mappings**:
  - **NIST Cybersecurity Framework (CSF) v2**: Identify, Protect, Detect, Respond, Recover.
  - **ISO/IEC 27001:2022**: A.5.24 Incident Management, A.5.28 Collection of Evidence.
- **Outputs**:
  - Executive summary, root cause analysis, MTTR/MTTD calculations, and preventive hardening recommendations.
  - Downloadable PDF/JSON compliance dossier stored in `generated_reports`.

---

## 7. Model Context Protocol (MCP) Tool Agent (`mcp_agent`)

- **Role**: Interacts with external security appliances over Anthropic Model Context Protocol tools.
- **Exposed MCP Tools**:
  - `isolate_endpoint`: Quarantines device network adapters via EDR agent.
  - `block_ip_address`: Pushes drop rules to edge firewalls (Palo Alto, AWS WAF).
  - `revoke_user_session`: Invalidates refresh tokens via Okta / Microsoft Graph API.
  - `query_threat_intelligence`: Retrieves reputations from VirusTotal / AlienVault OTX.
- **Safety Modes**:
  - Dry-run validation prevents destructive network outages by testing syntax and blast radius prior to execution.
