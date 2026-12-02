import time
import uuid
from datetime import datetime
from typing import Dict, Any
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.user import User
from backend.app.models.audit import AuditLog
from backend.app.mcp.registry import MCP_TOOLS_REGISTRY

class MCPServer:
    def __init__(self):
        self.tools = {t["name"]: t for t in MCP_TOOLS_REGISTRY}

    def list_tools(self) -> list:
        return MCP_TOOLS_REGISTRY

    async def execute_tool(
        self,
        db: AsyncSession,
        current_user: User,
        tool_name: str,
        arguments: Dict[str, Any],
        dry_run: bool = True,
        approval_token: str = None
    ) -> Dict[str, Any]:
        start_time = time.time()
        tool = self.tools.get(tool_name)
        if not tool:
            raise HTTPException(status_code=404, detail=f"MCP tool '{tool_name}' is not registered.")

        # 1. High impact security check
        if tool["is_high_impact"] and not dry_run:
            if not approval_token:
                raise HTTPException(
                    status_code=403,
                    detail=f"CRITICAL SAFETY VIOLATION: Execution of high-impact tool '{tool_name}' requires explicit human approval token."
                )

        # 2. Mock / Adapter simulation execution
        result_payload = {}
        if tool_name == "isolate_endpoint":
            hostname = arguments.get("hostname", "unknown-host")
            result_payload = {
                "action": "isolate_endpoint",
                "target": hostname,
                "status": "DRY_RUN_ISOLATION_SIMULATED" if dry_run else "ENDPOINT_ISOLATED",
                "details": f"EDR network containment rule configured for {hostname}. Inbound/outbound non-SOC traffic dropped."
            }
        elif tool_name == "block_ip_address":
            ip = arguments.get("ip_address", "0.0.0.0")
            result_payload = {
                "action": "block_ip_address",
                "target": ip,
                "status": "DRY_RUN_FIREWALL_SIMULATED" if dry_run else "RULE_COMMITTED",
                "details": f"Border firewall ACL rule committed: DROP ALL SRC={ip} DST=ANY."
            }
        elif tool_name == "lookup_asset":
            asset = arguments.get("asset_identifier", "")
            result_payload = {
                "asset_identifier": asset,
                "os": "Windows Server 2022 Datacenter",
                "criticality": "Tier 0 (Domain Controller)",
                "assigned_owner": "IT Infrastructure SecOps",
                "edr_agent_status": "Online (v7.12.0)",
                "active_vulnerabilities": ["CVE-2024-21412 (CVSS 8.1)", "CVE-2023-36884 (CVSS 7.5)"]
            }
        elif tool_name == "query_threat_intelligence":
            ioc_val = arguments.get("ioc_value", "")
            result_payload = {
                "ioc": ioc_val,
                "reputation": "MALICIOUS",
                "confidence_score": 98,
                "threat_actor": "APT29 / Nobelium",
                "malware_family": "Cobalt Strike Beacon",
                "first_seen": "2026-01-14",
                "last_active": "2026-11-04"
            }
        elif tool_name == "revoke_user_session":
            user = arguments.get("username", "")
            result_payload = {
                "action": "revoke_user_session",
                "target": user,
                "status": "DRY_RUN_REVOCATION_SIMULATED" if dry_run else "SESSIONS_TERMINATED",
                "details": f"Kerberos ticket-granting tickets invalidated for {user}. OIDC refresh tokens revoked."
            }
        else:
            result_payload = {
                "tool": tool_name,
                "arguments": arguments,
                "status": "EXECUTED",
                "message": "Tool executed successfully through MCP cybersecurity adapter."
            }

        duration = round((time.time() - start_time) * 1000, 2)
        audit_id = f"MCP-AUD-{uuid.uuid4().hex[:8]}"

        # 3. Audit trail
        audit = AuditLog(
            event_type="MCP_TOOL_EXECUTION",
            actor=current_user.username,
            role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
            action=f"MCP Tool Execute: {tool_name} (DryRun={dry_run})",
            resource=tool_name,
            status="DRY_RUN_SUCCESS" if dry_run else "SUCCESS",
            details={
                "audit_id": audit_id,
                "arguments": arguments,
                "duration_ms": duration,
                "high_impact": tool["is_high_impact"],
            }
        )
        db.add(audit)
        await db.commit()

        return {
            "tool_name": tool_name,
            "status": "DRY_RUN_SUCCESS" if dry_run else "SUCCESS",
            "result": result_payload,
            "dry_run": dry_run,
            "execution_time_ms": duration,
            "audit_id": audit_id,
            "timestamp": datetime.utcnow()
        }

mcp_server = MCPServer()

