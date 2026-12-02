from typing import Dict, Any, List

MCP_TOOLS_REGISTRY: List[Dict[str, Any]] = [
    {
        "name": "search_security_events",
        "description": "Query SIEM and EDR event telemetry by time range, asset, or severity.",
        "category": "investigation",
        "is_high_impact": False,
        "supports_dry_run": False,
        "required_role": "soc_analyst",
        "parameters": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "string", "description": "Hostname or asset tag"},
                "limit": {"type": "integer", "default": 25},
                "severity": {"type": "string", "enum": ["Low", "Medium", "High", "Critical"]}
            }
        }
    },
    {
        "name": "get_incident_details",
        "description": "Retrieve comprehensive incident record, timeline, and risk metrics.",
        "category": "investigation",
        "is_high_impact": False,
        "supports_dry_run": False,
        "required_role": "soc_analyst",
        "parameters": {
            "type": "object",
            "properties": {
                "incident_id": {"type": "string", "description": "Incident identifier e.g. INC-2026-001"}
            },
            "required": ["incident_id"]
        }
    },
    {
        "name": "lookup_asset",
        "description": "Enrich asset context: OS, IP, owner, business criticality, vulnerability status.",
        "category": "enrichment",
        "is_high_impact": False,
        "supports_dry_run": False,
        "required_role": "soc_analyst",
        "parameters": {
            "type": "object",
            "properties": {
                "asset_identifier": {"type": "string", "description": "Hostname or IP address"}
            },
            "required": ["asset_identifier"]
        }
    },
    {
        "name": "query_threat_intelligence",
        "description": "Query threat intelligence databases (VirusTotal, MISP, OTX) for an IOC.",
        "category": "investigation",
        "is_high_impact": False,
        "supports_dry_run": False,
        "required_role": "soc_analyst",
        "parameters": {
            "type": "object",
            "properties": {
                "ioc_type": {"type": "string", "enum": ["ip", "domain", "sha256", "md5"]},
                "ioc_value": {"type": "string", "description": "Value of indicator"}
            },
            "required": ["ioc_type", "ioc_value"]
        }
    },
    {
        "name": "isolate_endpoint",
        "description": "CRITICAL CONTAINMENT: Sever network connectivity of a host via EDR agent. Requires Human Approval.",
        "category": "containment",
        "is_high_impact": True,
        "supports_dry_run": True,
        "required_role": "incident_responder",
        "parameters": {
            "type": "object",
            "properties": {
                "hostname": {"type": "string", "description": "Target hostname to isolate"},
                "isolation_comment": {"type": "string", "description": "Reason for containment"}
            },
            "required": ["hostname"]
        }
    },
    {
        "name": "block_ip_address",
        "description": "CRITICAL CONTAINMENT: Inject firewall drop rule on perimeter gateways. Requires Human Approval.",
        "category": "containment",
        "is_high_impact": True,
        "supports_dry_run": True,
        "required_role": "incident_responder",
        "parameters": {
            "type": "object",
            "properties": {
                "ip_address": {"type": "string", "description": "External IP address to block"},
                "duration_hours": {"type": "integer", "default": 72}
            },
            "required": ["ip_address"]
        }
    },
    {
        "name": "revoke_user_session",
        "description": "Terminate Kerberos/OIDC sessions and reset credentials for a compromised identity.",
        "category": "containment",
        "is_high_impact": True,
        "supports_dry_run": True,
        "required_role": "incident_responder",
        "parameters": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Target user identity to revoke"}
            },
            "required": ["username"]
        }
    },
    {
        "name": "verify_recovery_status",
        "description": "Inspect post-containment system health, patch verification, and clean telemetry.",
        "category": "recovery",
        "is_high_impact": False,
        "supports_dry_run": False,
        "required_role": "incident_responder",
        "parameters": {
            "type": "object",
            "properties": {
                "asset_id": {"type": "string", "description": "Target asset under recovery"}
            },
            "required": ["asset_id"]
        }
    }
]

