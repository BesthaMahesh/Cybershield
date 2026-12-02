import sqlite3
import json
from datetime import datetime, timedelta

conn = sqlite3.connect('cybershield.db')
c = conn.cursor()

# Clear duplicate and test incidents
c.execute("DELETE FROM incidents")
c.execute("DELETE FROM response_plans")

now = datetime.utcnow()

seed_incidents = [
    (
        "INC-2026-001",
        "Ransomware behavior on FIN-SRV-07",
        "Mass file encryption detected, matches MITRE T1486. Agent confidence 97%. Impact: finance reporting service offline until restored.",
        "Awaiting approval",
        "Critical",
        "Sarah Connor (Lead SOC Analyst)",
        9.6,
        "Critical severity ransomware behavior detected on core financial production server FIN-SRV-07.",
        json.dumps(["FIN-SRV-07"]),
        json.dumps(["FIN-SRV-07", "198.51.100.42", "wannacry_variant.bin"]),
        json.dumps(["TA0006 - Credential Access", "TA0008 - Lateral Movement", "TA0040 - Impact"]),
        "Mass file encryption detected, matches MITRE T1486. Agent confidence 97%. Via EDR tool (MCP). Impact: finance reporting service offline until restored.",
        "Phishing email opened -> Malicious macro spawns PowerShell -> Lateral move to FIN-SRV-07 -> Mass file encryption",
        json.dumps([
            {"time": "09:12", "event": "Phishing email opened by r.menon", "agent": "Threat Detection Agent"},
            {"time": "09:15", "event": "Malicious macro spawns PowerShell (T1059)", "agent": "Threat Detection Agent"},
            {"time": "09:21", "event": "Credential dump, lateral move to FIN-SRV-07", "agent": "Investigation Agent"},
            {"time": "09:26", "event": "Mass file encryption begins (T1486)", "agent": "Risk Assessment Agent"}
        ]),
        (now - timedelta(minutes=45)).strftime("%Y-%m-%d %H:%M:%S"),
        (now - timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
    ),
    (
        "INC-2026-002",
        "Impossible travel - admin account",
        "Login from two countries within 12 minutes (Hyderabad, India at 08:50 and Frankfurt, Germany at 09:02). Multi-factor authentication bypass detected.",
        "Investigating",
        "Critical",
        "David Miller (Senior IR Engineer)",
        9.1,
        "Geo-velocity calculated in excess of 4,000 km/h between concurrent Okta sessions.",
        json.dumps([]),
        json.dumps(["admin.kiran"]),
        json.dumps(["TA0001 - Initial Access", "TA0003 - Persistence"]),
        "Login from two countries within 12 minutes. Multi-factor authentication bypass detected. Immediate session termination and credential reset recommended.",
        "Compromised Session Cookie -> Geo-Distributed Login Anomaly",
        json.dumps([
            {"time": "08:50", "event": "Successful authentication for admin.kiran from Hyderabad (IP 103.21.14.8)", "agent": "Threat Detection Agent"},
            {"time": "08:56", "event": "New Okta cloud session cookie provisioned", "agent": "Investigation Agent"},
            {"time": "09:02", "event": "Console access attempt from Frankfurt (IP 185.190.142.12)", "agent": "Investigation Agent"},
            {"time": "09:05", "event": "Impossible travel velocity alert triggered by CloudTrail", "agent": "Risk Assessment Agent"}
        ]),
        (now - timedelta(minutes=35)).strftime("%Y-%m-%d %H:%M:%S"),
        (now - timedelta(minutes=8)).strftime("%Y-%m-%d %H:%M:%S")
    ),
    (
        "INC-2026-003",
        "C2 beaconing to known bad IP",
        "Perimeter firewall detected periodic encrypted HTTPS beacons with 60s jitter to known Cobalt Strike command node 198.51.100.42.",
        "Scoring",
        "High",
        "Alex Vance (CISO)",
        8.4,
        "High confidence threat intel match to APT29 (Nobelium) infrastructure.",
        json.dumps(["EDGE-GW-02"]),
        json.dumps(["198.51.100.42", "apt29-c2.darknet.org"]),
        json.dumps(["TA0011 - Command and Control", "TA0010 - Exfiltration"]),
        "Command and control beaconing detected to external address 198.51.100.42. Perimeter drop rule recommended to sever connection.",
        "C2 Beaconing -> Perimeter Network Egress",
        json.dumps([
            {"time": "07:40", "event": "Border firewall logs outbound SYN to 198.51.100.42:443", "agent": "Threat Detection Agent"},
            {"time": "07:55", "event": "Continuous beaconing detected with jitter 12%", "agent": "Threat Detection Agent"},
            {"time": "08:10", "event": "Threat Intel matches IOC to APT29 Cobalt Strike C2", "agent": "Investigation Agent"},
            {"time": "08:22", "event": "Risk Assessment Agent calculated risk score 84", "agent": "Risk Assessment Agent"}
        ]),
        (now - timedelta(minutes=75)).strftime("%Y-%m-%d %H:%M:%S"),
        (now - timedelta(minutes=15)).strftime("%Y-%m-%d %H:%M:%S")
    ),
    (
        "INC-2026-004",
        "Suspicious PowerShell on HR-LT-112",
        "Obfuscated Base64-encoded PowerShell script executed from temporary user folder bypassing AMSI.",
        "Contained",
        "High",
        "Sarah Connor (Lead SOC Analyst)",
        7.2,
        "Host quarantined successfully. Memory forensic acquisition in progress.",
        json.dumps(["HR-LT-112"]),
        json.dumps(["HR-LT-112", "amsi_bypass.ps1"]),
        json.dumps(["TA0002 - Execution", "TA0005 - Defense Evasion"]),
        "Workstation HR-LT-112 isolated following analyst authorization. No active lateral connections detected.",
        "Spear-phishing attachment -> Obfuscated PowerShell Execution",
        json.dumps([
            {"time": "06:30", "event": "User downloaded unverified archive attachment", "agent": "Threat Detection Agent"},
            {"time": "06:35", "event": "PowerShell spawned with -enc flag bypassing AMSI", "agent": "Threat Detection Agent"},
            {"time": "06:42", "event": "Endpoint isolation authorized by David Miller", "agent": "Human Gatekeeper"},
            {"time": "06:45", "event": "Host HR-LT-112 successfully quarantined", "agent": "Recovery Agent"}
        ]),
        (now - timedelta(hours=2)).strftime("%Y-%m-%d %H:%M:%S"),
        (now - timedelta(minutes=40)).strftime("%Y-%m-%d %H:%M:%S")
    ),
    (
        "INC-2026-005",
        "Phishing campaign · 14 recipients",
        "Executive credential harvesting lure delivered to 14 finance employees. All 14 messages quarantined at email gateway.",
        "Resolved",
        "Medium",
        "Elena Rostova (SecOps Manager)",
        5.5,
        "All messages purged. Zero recipient interaction or credential entry detected.",
        json.dumps([]),
        json.dumps(["payroll-update@secure-hr-portal.com"]),
        json.dumps(["TA0001 - Initial Access"]),
        "Phishing lure delivered to multiple mailboxes. Inbound messages quarantined and sender blocked.",
        "Inbound Email -> Phishing Redirect Link",
        json.dumps([
            {"time": "05:10", "event": "Inbound spearphishing email delivered to 14 inboxes", "agent": "Threat Detection Agent"},
            {"time": "05:12", "event": "Mail gateway automated sandbox flags malicious redirect", "agent": "Investigation Agent"},
            {"time": "05:14", "event": "Quarantine executed across all 14 recipient mailboxes", "agent": "Response Agent"},
            {"time": "05:20", "event": "Incident marked resolved by Elena Rostova", "agent": "Reporting Agent"}
        ]),
        (now - timedelta(hours=3)).strftime("%Y-%m-%d %H:%M:%S"),
        (now - timedelta(hours=1)).strftime("%Y-%m-%d %H:%M:%S")
    )
]

c.executemany("""
INSERT INTO incidents (
    incident_id, title, description, status, severity, assigned_analyst, risk_score,
    risk_explanation, affected_assets, indicators, mitre_attack_tactics,
    ai_investigation_summary, attack_vector, timeline, created_at, updated_at
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
""", seed_incidents)

# Seed corresponding response plans
plans = [
    (
        "PLAN-INC-2026-001",
        "INC-2026-001",
        json.dumps([{
            "action_id": "ACT-01",
            "action_title": "Isolate FIN-SRV-07 from network",
            "action_type": "isolate_host",
            "target": "FIN-SRV-07",
            "justification": "Mass file encryption detected, matches MITRE T1486. Agent confidence 97%. Via EDR tool (MCP). Impact: finance reporting service offline until restored.",
            "is_high_impact": True,
            "approved": False,
            "status": "Pending Approval"
        }]),
        "Pending Approval",
        None,
        None,
        0,
        "[]"
    ),
    (
        "PLAN-INC-2026-002",
        "INC-2026-002",
        json.dumps([{
            "action_id": "ACT-01",
            "action_title": "Revoke active sessions, force password reset and require MFA for admin.kiran",
            "action_type": "revoke_session",
            "target": "admin.kiran",
            "justification": "Login from two countries within 12 minutes. Multi-factor authentication bypass detected. Immediate session termination and credential reset recommended.",
            "is_high_impact": True,
            "approved": False,
            "status": "Pending Approval"
        }]),
        "Pending Approval",
        None,
        None,
        0,
        "[]"
    ),
    (
        "PLAN-INC-2026-003",
        "INC-2026-003",
        json.dumps([{
            "action_id": "ACT-01",
            "action_title": "Apply Border NGFW Drop Rule for 198.51.100.42",
            "action_type": "block_ip",
            "target": "198.51.100.42",
            "justification": "Command and control beaconing detected to external address 198.51.100.42. Perimeter drop rule recommended to sever connection.",
            "is_high_impact": True,
            "approved": False,
            "status": "Pending Approval"
        }]),
        "Pending Approval",
        None,
        None,
        0,
        "[]"
    ),
    (
        "PLAN-INC-2026-004",
        "INC-2026-004",
        json.dumps([{
            "action_id": "ACT-01",
            "action_title": "Isolate HR-LT-112 from network",
            "action_type": "isolate_host",
            "target": "HR-LT-112",
            "justification": "AMSI bypass detected on workstation HR-LT-112. Endpoint isolated to prevent lateral movement.",
            "is_high_impact": True,
            "approved": True,
            "status": "EXECUTED"
        }]),
        "Action Approved",
        "Sarah Connor",
        (now - timedelta(minutes=40)).isoformat(),
        0,
        "[]"
    ),
    (
        "PLAN-INC-2026-005",
        "INC-2026-005",
        json.dumps([{
            "action_id": "ACT-01",
            "action_title": "Quarantine email messages from payroll-update@secure-hr-portal.com",
            "action_type": "quarantine_email",
            "target": "payroll-update@secure-hr-portal.com",
            "justification": "Phishing lure delivered to multiple mailboxes. Inbound messages quarantined and sender blocked.",
            "is_high_impact": False,
            "approved": True,
            "status": "EXECUTED"
        }]),
        "Action Approved",
        "Elena Rostova",
        (now - timedelta(hours=1)).isoformat(),
        0,
        "[]"
    )
]

c.executemany("""
INSERT INTO response_plans (
    plan_id, incident_id, actions, approval_status, approved_by, approval_timestamp, is_dry_run, execution_results
) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
""", plans)

conn.commit()
print("Successfully seeded clean, unique incidents and response plans!")
conn.close()

