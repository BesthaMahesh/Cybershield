import hashlib
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple

import jwt
from jwt import InvalidTokenError
from fastapi import HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from backend.app.core.config import settings
from backend.app.governance.guardrails import SecurityGuardrail, record_guardrail_event
from backend.app.mcp.registry import MCP_TOOLS_REGISTRY
from backend.app.models.audit import AuditLog, MCPUsedToken
from backend.app.models.user import User


def _get_mcp_secret() -> str:
    secret = (settings.MCP_TOKEN_SECRET or "").strip()
    if len(secret) < 32:
        raise HTTPException(
            status_code=500,
            detail="MCP_TOKEN_SECRET is not configured with at least 32 characters.",
        )
    if secret == settings.JWT_SECRET:
        raise HTTPException(
            status_code=500,
            detail="MCP_TOKEN_SECRET must be distinct from JWT_SECRET.",
        )
    return secret


def canonical_params_hash(arguments: Optional[Dict[str, Any]]) -> str:
    normalized = json.dumps(arguments or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def map_action_to_mcp_tool(action_type: str, target: str) -> Tuple[str, Dict[str, Any]]:
    normalized = (action_type or "").strip().lower()
    if normalized in {"isolate_host", "isolate_endpoint", "quarantine_host"}:
        return "isolate_endpoint", {"hostname": target}
    if normalized in {"block_ip", "block_ip_address", "block_subnet"}:
        return "block_ip_address", {"ip_address": target}
    if normalized in {"revoke_session", "revoke_user_session", "reset_credentials"}:
        return "revoke_user_session", {"username": target}
    return normalized or "containment_adapter", {"target": target}


def issue_mcp_approval_token(
    action_id: str,
    incident_id: str,
    tool_name: str,
    arguments: Dict[str, Any],
    approver: str,
) -> str:
    secret = _get_mcp_secret()
    now = datetime.now(timezone.utc)
    exp = now + timedelta(minutes=5)
    payload = {
        "typ": "mcp_approval",
        "jti": uuid.uuid4().hex,
        "action_id": action_id,
        "incident_id": incident_id,
        "tool_name": tool_name,
        "params_hash": canonical_params_hash(arguments),
        "approver": approver,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    return jwt.encode(payload, secret, algorithm="HS256")


class MCPServer:
    def __init__(self):
        self.tools = {t["name"]: t for t in MCP_TOOLS_REGISTRY}

    def list_tools(self) -> list:
        return MCP_TOOLS_REGISTRY

    def _extract_target(self, tool_name: str, arguments: Dict[str, Any]) -> str:
        for key in ("hostname", "ip_address", "username", "target", "domain", "ioc_value"):
            val = arguments.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
        return ""

    def simulate(self, tool_name: str, arguments: Dict[str, Any]) -> Dict[str, Any]:
        """Non-mutating simulated adapter execution for dry-run previews."""
        target = self._extract_target(tool_name, arguments) or "unspecified-target"
        if tool_name == "isolate_endpoint":
            would_change = f"Would configure EDR network containment rule for {target} (SOC management plane kept reachable)."
        elif tool_name == "block_ip_address":
            would_change = f"Would commit border firewall ACL rule: DROP ALL SRC={target} DST=ANY."
        elif tool_name == "revoke_user_session":
            would_change = f"Would revoke active OIDC/Kerberos sessions for {target} and require step-up auth."
        else:
            would_change = f"Would invoke simulated adapter '{tool_name}' on target {target}."
        return {
            "adapter": "Simulated adapter",
            "simulation_only": True,
            "action": tool_name,
            "target": target,
            "status": "DRY_RUN_SIMULATED",
            "would_change": would_change,
        }

    async def execute_tool(
        self,
        db: AsyncSession,
        current_user: User,
        tool_name: str,
        arguments: Dict[str, Any],
        dry_run: bool = True,
        approval_token: Optional[str] = None,
    ) -> Dict[str, Any]:
        start_time = time.time()
        tool = self.tools.get(tool_name)
        if not tool:
            raise HTTPException(status_code=404, detail=f"MCP tool '{tool_name}' is not registered.")

        # 0. Guardrail: protected target validation on every containment / target tool
        target = self._extract_target(tool_name, arguments)
        if target:
            is_safe_target, reason = SecurityGuardrail.validate_action_target(tool_name, target)
            await record_guardrail_event(
                db=db,
                check_name="target_protection",
                verdict="ALLOW" if is_safe_target else "BLOCK",
                raw_text=f"{tool_name}:{target}",
                username=current_user.username,
                details={"tool": tool_name, "target": target, "reason": reason},
            )
            if not is_safe_target:
                await db.commit()
                raise HTTPException(status_code=403, detail=reason)

        # 1. High impact security check: signed, param-bound, single-use token
        token_payload: Optional[Dict[str, Any]] = None
        if tool["is_high_impact"] and not dry_run:
            if not approval_token:
                raise HTTPException(
                    status_code=403,
                    detail=f"CRITICAL SAFETY VIOLATION: Execution of high-impact tool '{tool_name}' requires explicit signed approval token.",
                )
            try:
                secret = _get_mcp_secret()
                header = jwt.get_unverified_header(approval_token)
                if header.get("alg") != "HS256":
                    raise HTTPException(status_code=403, detail="Invalid MCP approval token algorithm.")
                token_payload = jwt.decode(
                    approval_token,
                    secret,
                    algorithms=["HS256"],
                    options={
                        "require": [
                            "typ",
                            "jti",
                            "action_id",
                            "incident_id",
                            "tool_name",
                            "params_hash",
                            "approver",
                            "iat",
                            "exp",
                        ]
                    },
                )
            except InvalidTokenError:
                raise HTTPException(status_code=403, detail="Invalid or expired MCP approval token.")

            if token_payload.get("typ") != "mcp_approval":
                raise HTTPException(status_code=403, detail="Invalid MCP approval token type.")
            if token_payload.get("tool_name") != tool_name:
                raise HTTPException(
                    status_code=403,
                    detail="MCP approval token is not authorized for this tool.",
                )
            if token_payload.get("params_hash") != canonical_params_hash(arguments):
                raise HTTPException(
                    status_code=403,
                    detail="MCP approval token parameters do not match approved arguments.",
                )

            jti = str(token_payload["jti"])
            existing = await db.execute(select(MCPUsedToken).filter(MCPUsedToken.jti == jti))
            if existing.scalars().first():
                raise HTTPException(
                    status_code=403,
                    detail="MCP approval token has already been used (single-use violation).",
                )
            db.add(
                MCPUsedToken(
                    jti=jti,
                    action_id=str(token_payload["action_id"]),
                    tool_name=tool_name,
                    actor=current_user.username,
                )
            )
            await db.flush()

        # 2. Simulated / Adapter execution
        if dry_run:
            result_payload = self.simulate(tool_name, arguments)
        elif tool_name == "isolate_endpoint":
            hostname = arguments.get("hostname", "unknown-host")
            result_payload = {
                "adapter": "Simulated adapter",
                "action": "isolate_endpoint",
                "target": hostname,
                "status": "ENDPOINT_ISOLATED",
                "details": f"Simulated EDR network containment rule configured for {hostname}.",
            }
        elif tool_name == "block_ip_address":
            ip = arguments.get("ip_address", "0.0.0.0")
            result_payload = {
                "adapter": "Simulated adapter",
                "action": "block_ip_address",
                "target": ip,
                "status": "RULE_COMMITTED",
                "details": f"Simulated border firewall ACL rule committed: DROP ALL SRC={ip} DST=ANY.",
            }
        elif tool_name == "revoke_user_session":
            user = arguments.get("username", "")
            result_payload = {
                "adapter": "Simulated adapter",
                "action": "revoke_user_session",
                "target": user,
                "status": "SESSIONS_TERMINATED",
                "details": f"Simulated session revocation executed for {user}.",
            }
        else:
            result_payload = {
                "adapter": "Simulated adapter",
                "tool": tool_name,
                "arguments": arguments,
                "status": "EXECUTED",
                "message": "Tool executed via simulated MCP cybersecurity adapter.",
            }

        duration = round((time.time() - start_time) * 1000, 2)
        audit_id = f"MCP-AUD-{uuid.uuid4().hex[:8]}"

        audit = AuditLog(
            event_type="MCP_TOOL_EXECUTION",
            actor=current_user.username,
            role=current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role),
            action=f"MCP Tool Execute: {tool_name} (DryRun={dry_run})",
            resource=tool_name,
            status="DRY_RUN_SUCCESS" if dry_run else "SUCCESS",
            details={
                "audit_id": audit_id,
                "target": target,
                "duration_ms": duration,
                "high_impact": tool["is_high_impact"],
                "approval_jti": token_payload.get("jti") if token_payload else None,
            },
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
            "timestamp": datetime.utcnow(),
        }


mcp_server = MCPServer()
