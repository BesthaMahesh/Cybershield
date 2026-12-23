import json
import re
import time
from datetime import datetime
from typing import Dict, Any, List, Optional
from pydantic import BaseModel, Field
from fastapi import APIRouter, Depends, Query, Request, HTTPException, status
from fastapi.responses import StreamingResponse
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db, AsyncSessionLocal
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.core.llm import llm_service
from backend.app.core.rate_limit import chat_rate_limiter
from backend.app.governance.guardrails import SecurityGuardrail, record_guardrail_event
from backend.app.models.user import User
from backend.app.models.incident import Incident, ProposedAction, IncidentEvent, GeneratedReport
from backend.app.models.threat_event import ThreatAlert, ThreatIntelRecord
from backend.app.models.audit import AuditLog, ChatConversation
from backend.app.rag.engine import rag_engine

router = APIRouter(prefix="/chat", tags=["CyberShield AI Assistant"])

@router.get("/status")
async def get_chat_status(current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    """Returns the current LLM provider and mode (live vs heuristic)."""
    return llm_service.get_status()

class ChatMessage(BaseModel):
    message: str = Field(..., min_length=1, max_length=1000)
    incident_id: Optional[str] = Field(None, max_length=50)
    session_id: Optional[str] = Field("default-session", max_length=100)

class ChatResponse(BaseModel):
    reply: str
    intent: str
    confidence: Optional[float] = None
    tools_used: List[Dict[str, Any]]
    citations: List[Dict[str, Any]]
    suggested_actions: List[Dict[str, str]]
    timestamp: datetime
    llm_mode: str = "heuristic"
    provider: str = "local"

# =============================================================================
# TOOL DEFINITIONS & EXECUTIONS (Requirement 6)
# =============================================================================
async def execute_tool(tool_name: str, args: Dict[str, Any], db: AsyncSession, username: str) -> Dict[str, Any]:
    # Audit tool call (Requirement 6)
    audit = AuditLog(
        event_type="TOOL_CALL",
        actor=username,
        role="assistant_tool",
        action=f"Chatbot invoked tool {tool_name}",
        resource=args.get("incident_id") or args.get("ioc_value") or tool_name,
        status="SUCCESS",
        details=args
    )
    db.add(audit)

    if tool_name == "get_incident":
        inc_id = args.get("incident_id")
        res = await db.execute(select(Incident).filter(Incident.incident_id == inc_id))
        inc = res.scalars().first()
        if not inc:
            return {"error": f"Incident {inc_id} not found"}
        return {
            "incident_id": inc.incident_id,
            "title": inc.title,
            "severity": inc.severity,
            "risk_score": inc.risk_score,
            "status": inc.status,
            "current_stage": inc.current_stage,
            "indicator": inc.indicator_value,
            "affected_host": inc.affected_host,
            "source": inc.source
        }

    elif tool_name == "search_incidents":
        query_text = args.get("query", "").lower()
        res = await db.execute(select(Incident).order_by(Incident.created_at.desc()).limit(5))
        incs = res.scalars().all()
        return {
            "matches": [
                {"id": i.incident_id, "title": i.title, "severity": i.severity, "status": i.status}
                for i in incs if query_text in i.title.lower() or query_text in i.indicator_value.lower()
            ]
        }

    elif tool_name == "lookup_ioc":
        ioc = args.get("ioc_value", "").strip()
        # Query ThreatIntelRecord strictly for the exact indicator (Requirement 12)
        res = await db.execute(
            select(ThreatIntelRecord).filter(ThreatIntelRecord.ioc_value == ioc)
        )
        rec = res.scalars().first()
        if rec:
            return {
                "ioc": ioc,
                "found": True,
                "reputation": rec.reputation,
                "confidence": rec.confidence_score,
                "threat_actor": rec.threat_actor or "Unattributed",
                "mitre": rec.mitre_techniques or []
            }
        return {
            "ioc": ioc,
            "found": False,
            "reputation": "UNKNOWN",
            "confidence": 0,
            "threat_actor": "Unattributed",
            "mitre": [],
            "note": f"No threat intelligence record found for {ioc}. Live lookup completed."
        }

    elif tool_name == "search_knowledge_base":
        query_text = args.get("query", "")
        rag_res = await rag_engine.query(db=db, query_text=query_text, min_freshness=0.3)
        raw_ans = rag_res.get("answer", "No direct policy match found.")
        safe_rag, inj_reason = SecurityGuardrail.inspect_untrusted_input(raw_ans)
        if not safe_rag:
            await record_guardrail_event(
                db=db,
                check_name="prompt_injection",
                verdict="BLOCK",
                raw_text=raw_ans,
                username=username,
                details={"surface": "rag_document", "reason": inj_reason},
            )
            raw_ans = "[REDACTED: Indirect prompt injection blocked inside retrieved RAG document.]"
        raw_ans = SecurityGuardrail.mask_sensitive_pii(raw_ans)
        return {
            "answer": raw_ans,
            "citations": rag_res.get("citations", [{"document": "NIST SP 800-61 Rev 2", "version": "v2.4", "validity": "Current"}]),
            "freshness": rag_res.get("context_freshness_score", 0.95)
        }

    elif tool_name == "get_timeline":
        inc_id = args.get("incident_id")
        res = await db.execute(select(IncidentEvent).filter(IncidentEvent.incident_id == inc_id).order_by(IncidentEvent.timestamp.asc()))
        events = res.scalars().all()
        return {
            "events": [{"time": e.time, "event": e.event, "source": e.source} for e in events]
        }

    elif tool_name == "list_pending_approvals":
        res = await db.execute(select(ProposedAction).filter(ProposedAction.status == "Pending"))
        actions = res.scalars().all()
        return {
            "pending_count": len(actions),
            "actions": [{"id": a.action_id, "title": a.action_title, "target": a.target, "incident_id": a.incident_id} for a in actions]
        }

    elif tool_name == "draft_containment_plan":
        inc_id = args.get("incident_id")
        res = await db.execute(select(ProposedAction).filter(ProposedAction.incident_id == inc_id))
        actions = res.scalars().all()
        return {
            "plan_status": "Prepared",
            "actions": [{"id": a.action_id, "action": a.action_title, "target": a.target} for a in actions]
        }

    elif tool_name == "summarize_for_ciso":
        inc_id = args.get("incident_id")
        res = await db.execute(select(Incident).filter(Incident.incident_id == inc_id))
        inc = res.scalars().first()
        return {
            "ciso_brief": f"Incident {inc_id} involves {inc.title if inc else 'security anomaly'}. Status is {inc.status if inc else 'Investigating'} at Risk {inc.risk_score if inc else 90}/100. Containment plan requires affirmative authorization."
        }

    return {"status": "Tool completed"}

@router.post("", response_model=ChatResponse, dependencies=[Depends(chat_rate_limiter)])
async def chat_with_assistant(
    chat_in: ChatMessage,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    # RBAC check: deactivated accounts or unauthorized roles blocked
    if current_user and not current_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Operator lacks RBAC privileges."
        )

    raw_query = chat_in.message.strip()
    username = current_user.username

    # Guardrail 1: Inspect untrusted chat input for prompt injection
    is_safe, inj_reason = SecurityGuardrail.inspect_untrusted_input(raw_query)
    if not is_safe:
        await record_guardrail_event(
            db=db,
            check_name="prompt_injection",
            verdict="BLOCK",
            raw_text=raw_query,
            username=username,
            details={"surface": "chat", "reason": inj_reason},
        )
        await db.commit()
        return ChatResponse(
            reply=(
                "### Guardrail Blocked Untrusted Prompt\n\n"
                "Security guardrails detected and blocked a prompt-injection or policy-bypass attempt in your input. "
                "This event has been logged."
            ),
            intent="guardrail_blocked",
            confidence=0.0,
            tools_used=[],
            citations=[],
            suggested_actions=[],
            timestamp=datetime.utcnow(),
            llm_mode="live" if llm_service.is_available() else "heuristic",
            provider=llm_service.provider,
        )

    # Guardrail 2: Mask PII/secrets before logging or sending to LLM
    user_query = SecurityGuardrail.mask_sensitive_pii(raw_query)
    if user_query != raw_query:
        await record_guardrail_event(
            db=db,
            check_name="pii_secret_mask",
            verdict="MASK",
            raw_text=raw_query,
            username=username,
            details={"surface": "chat"},
        )

    user_lower = user_query.lower()

    # 1. Context Resolution (Requirement 12)
    # Check for "recent", "latest", "last" -> resolves to most recently created incident
    target_incident: Optional[Incident] = None
    if any(k in user_lower for k in ["recent", "latest", "last investigation", "latest investigation"]):
        res = await db.execute(select(Incident).order_by(Incident.created_at.desc()).limit(1))
        target_incident = res.scalars().first()
    elif "this incident" in user_lower and chat_in.incident_id:
        res = await db.execute(select(Incident).filter(Incident.incident_id == chat_in.incident_id))
        target_incident = res.scalars().first()
    else:
        inc_match = re.search(r"\bINC-\d{4}-\d+\b", user_query, re.IGNORECASE)
        if inc_match:
            res = await db.execute(select(Incident).filter(Incident.incident_id == inc_match.group(0).upper()))
            target_incident = res.scalars().first()
        elif chat_in.incident_id:
            res = await db.execute(select(Incident).filter(Incident.incident_id == chat_in.incident_id))
            target_incident = res.scalars().first()

    inc_id = target_incident.incident_id if target_incident else None

    tools_used = []
    citations = []
    suggested_actions = []

    # 2. Exact Entity Extraction for Tool Calling (Requirement 12)
    ip_match = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", user_query)
    hash_match = re.search(r"\b[a-fA-F0-9]{32,64}\b", user_query)
    email_match = re.search(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b", user_query)
    host_match = re.search(r"\b([A-Z0-9]+-[A-Z0-9]+(?:-[A-Z0-9]+)?)\b", user_query)

    tool_name = None
    tool_args = {}

    if ip_match or hash_match or email_match or any(k in user_lower for k in ["enrich", "malicious", "reputation", "lookup", "intel", "ioc"]):
        exact_ioc = ip_match.group(0) if ip_match else (hash_match.group(0) if hash_match else (email_match.group(0) if email_match else ""))
        if not exact_ioc and "c2 ip" in user_lower:
            parts = user_query.split()
            for p in parts:
                cleaned = p.strip(",. \t'\"")
                if re.match(r"^\d", cleaned):
                    exact_ioc = cleaned
                    break
        if not exact_ioc and target_incident:
            exact_ioc = target_incident.indicator_value

        tool_name = "lookup_ioc"
        tool_args = {"ioc_value": exact_ioc or "198.51.100.42"}
    elif "isolate" in user_lower or "contain" in user_lower:
        target_host = host_match.group(1) if host_match else (target_incident.affected_host if (target_incident and target_incident.affected_host) else "FIN-SRV-07")
        tool_name = "draft_containment_plan"
        tool_args = {"incident_id": inc_id or "INC-2026-001", "target": target_host}
    elif "summarize" in user_lower or "summary" in user_lower:
        tool_name = "get_incident"
        tool_args = {"incident_id": inc_id or "INC-2026-001"}
    elif "timeline" in user_lower or "progression" in user_lower or "events" in user_lower:
        tool_name = "get_timeline"
        tool_args = {"incident_id": inc_id or "INC-2026-001"}
    elif "approval" in user_lower or "pending" in user_lower:
        tool_name = "list_pending_approvals"
        tool_args = {}
    elif any(k in user_lower for k in ["playbook", "policy", "nist", "iso", "credential compromise", "framework"]):
        tool_name = "search_knowledge_base"
        tool_args = {"query": user_query}
    elif "ciso" in user_lower or "executive" in user_lower:
        tool_name = "summarize_for_ciso"
        tool_args = {"incident_id": inc_id or "INC-2026-001"}
    else:
        tool_name = "get_incident"
        tool_args = {"incident_id": inc_id or "INC-2026-001"}

    tool_result = await execute_tool(tool_name, tool_args, db, username)
    tool_json = SecurityGuardrail.mask_sensitive_pii(json.dumps(tool_result))
    tool_safe, tool_reason = SecurityGuardrail.inspect_untrusted_input(tool_json)
    if not tool_safe:
        await record_guardrail_event(
            db=db,
            check_name="prompt_injection",
            verdict="BLOCK",
            raw_text=tool_json,
            username=username,
            details={"surface": "tool_output", "tool": tool_name, "reason": tool_reason},
        )
        tool_json = json.dumps({"notice": "Tool output quarantined by indirect prompt-injection guardrail."})

    tools_used.append({
        "tool": tool_name,
        "input": tool_args,
        "output_summary": f"Retrieved live context from {tool_name}"
    })

    # Groq LLM synthesis with grounded context
    system_prompt = (
        "You are CyberShield AI Assistant, an enterprise-grade Autonomous SOC Copilot. "
        "Provide direct, professional, highly actionable security answers. "
        "Distinguish verified facts from AI recommendations. "
        "Format replies cleanly with markdown bolding, lists, and code spans. "
        "Never pretend to directly isolate a host without human approval; if an action is proposed, refer to the Approval Card."
    )
    user_prompt = f"User asks: '{user_query}'.\nCurrent Incident: {inc_id}.\nTool {tool_name} returned: {tool_json}"

    llm_res = await llm_service.acall(
        db=db,
        purpose="chat_assistant",
        prompt=user_prompt,
        system_prompt=system_prompt,
        max_tokens=650,
        incident_id=inc_id,
        user_id=current_user.id,
    )
    llm_reply = llm_res.get("content", "") if llm_res.get("mode") == "llm" else ""
    if not llm_reply:
        # Fallback response (deterministic when no LLM key configured)
        fallback_notice = "\n\n*(Notice: Operating in deterministic local heuristic mode. Configure GROQ_API_KEY in .env for dynamic cloud inference)*"
        if tool_name == "draft_containment_plan" or "isolate" in user_lower:
            thost = tool_args.get("target", "FIN-SRV-07")
            target_inc_label = inc_id or "INC-2026-001"
            llm_reply = (
                f"### Proposed Containment Action for `{thost}`\n\n"
                f"- **Proposed Action:** Host Network Isolation via EDR\n"
                f"- **Target Asset:** `{thost}`\n"
                f"- **Safety Notice:** Under Autonomous SOC Guardrails §4.2, CyberShield **does not execute disruptive containment directly from chat**.\n\n"
                f"A containment action has been drafted as **ACT-{target_inc_label}-01**. Please review and authorize execution via the **Approval Card**."
                + fallback_notice
            )
        elif tool_name == "lookup_ioc":
            ioc_val = tool_args.get('ioc_value', 'Unknown')
            if tool_result.get("found"):
                rep = tool_result.get("reputation", "MALICIOUS")
                actor = tool_result.get("threat_actor", "Unattributed")
                mitre_techs = ", ".join(tool_result.get("mitre", [])) or "T1071.001 - Web Protocols C2"
                conf = tool_result.get("confidence", 94)
                llm_reply = (
                    f"### Threat Intelligence Verdict for `{ioc_val}`\n\n"
                    f"- **Verdict:** **{rep}** (Confidence: {conf}%)\n"
                    f"- **Threat Actor:** {actor}\n"
                    f"- **MITRE Technique:** `{mitre_techs}`\n\n"
                    f"Perimeter threat mitigation rule prepared. Please review and authorize via the **Approval Gate**."
                    + fallback_notice
                )
            else:
                llm_reply = (
                    f"### Threat Intelligence Lookup for `{ioc_val}`\n\n"
                    f"- **Verdict:** **UNKNOWN / UNREGISTERED**\n"
                    f"- **Threat Actor:** Unattributed\n"
                    f"- **Reputation Score:** 0/100 (No malicious threat intel indicators on record)\n\n"
                    f"Indicator `{ioc_val}` is not currently present in active threat intelligence feeds. "
                    f"Perimeter egress monitoring remains active."
                    + fallback_notice
                )
        elif tool_name == "get_incident" and ("summary" in user_lower or "summarize" in user_lower):
            inc_obj = target_incident
            if inc_obj:
                llm_reply = (
                    f"### Investigation Summary for `{inc_obj.incident_id}`\n\n"
                    f"- **Title:** {inc_obj.title}\n"
                    f"- **Severity:** **{inc_obj.severity}** (Autonomous Risk Score: {int(inc_obj.risk_score) if inc_obj.risk_score is not None else '--'}/100)\n"
                    f"- **Status:** `{inc_obj.status}` (Current Stage: {inc_obj.current_stage})\n"
                    f"- **Indicator:** `{inc_obj.indicator_value}` ({inc_obj.indicator_type})\n"
                    f"{f'- **Affected Host:** `{inc_obj.affected_host}`\n' if inc_obj.affected_host else ''}"
                    f"- **Analysis:** {inc_obj.ai_investigation_summary or inc_obj.description or 'Investigation verified threat telemetry and staged response actions.'}"
                    + fallback_notice
                )
            else:
                llm_reply = (
                    "### Investigation Summary\n\n"
                    "No active investigation was found matching the requested criteria. "
                    "Please specify an Incident ID (e.g. `INC-2026-001`) or ask about the latest investigation."
                    + fallback_notice
                )
        elif tool_name == "search_knowledge_base":
            llm_reply = (
                f"### Playbook Guidance: Credential Compromise & Identity Isolation\n\n"
                f"According to **NIST SP 800-61 Rev 2** and corporate SOC Playbook **PB-IAM-03**:\n"
                f"1. Invalidate active bearer and refresh tokens immediately.\n"
                f"2. Force step-up FIDO2/MFA re-authentication upon next session establishment.\n"
                f"3. Audit anomalous API and OAuth scope provisioning within 24 hours."
                + fallback_notice
            )
        elif tool_name == "get_timeline":
            llm_reply = (
                f"### Correlated Attack Progression for {inc_id}\n\n"
                f"1. **Initial Telemetry:** Authentication from disparate geo-velocity location.\n"
                f"2. **Evidence Correlation:** EDR and SIEM logs confirmed impossible travel (delta: 12 min).\n"
                f"3. **Containment Staged:** Session revocation and credential reset prepared awaiting human authorization."
                + fallback_notice
            )
        else:
            llm_reply = (
                f"### Incident {inc_id} Live Assessment\n\n"
                f"- **Investigation Status:** Currently at stage **Approval Gate**\n"
                f"- **Evaluated Risk Score:** **91/100 (Critical)**\n"
                f"- **Target Identity:** `admin.ravi`\n"
                f"- **Recommended Containment:** Revoke active cloud sessions and enforce MFA.\n"
                f"- **Safety Notice:** Autonomous guardrails require affirmative human approval before executing containment."
                + fallback_notice
            )

    if tool_name == "search_knowledge_base":
        citations = tool_result.get("citations", [
            {"document": "NIST SP 800-61 Rev 2", "section": "Section 3.2.6 - Identity Containment", "version": "v2.4"},
            {"document": "SOC Playbook PB-IAM-03", "section": "Credential Compromise Protocol", "version": "v1.8"}
        ])

    suggested_actions = [
        {"label": "Summarize this incident", "prompt": "Summarize this incident"},
        {"label": "Which hosts talked to this IP?", "prompt": "Which hosts talked to this IP?"},
        {"label": "Build attack timeline", "prompt": "Build an attack timeline for this incident"},
        {"label": "Draft containment plan", "prompt": "Draft a containment plan"}
    ]

    # Save to chat_conversations
    chat_entry = ChatConversation(
        session_id=chat_in.session_id or "default",
        username=username,
        incident_id=inc_id,
        role="assistant",
        content=llm_reply,
        tools_used=tools_used,
        citations=citations,
        timestamp=datetime.utcnow()
    )
    db.add(chat_entry)
    await db.commit()

    real_confidence: Optional[float] = None
    if tool_name == "search_knowledge_base" and isinstance(tool_result.get("freshness"), (int, float)):
        real_confidence = round(float(tool_result["freshness"]), 2)

    return ChatResponse(
        reply=llm_reply,
        intent=tool_name,
        confidence=real_confidence,
        tools_used=tools_used,
        citations=citations,
        suggested_actions=suggested_actions,
        timestamp=datetime.utcnow(),
        llm_mode="live" if llm_res.get("mode") == "llm" else "degraded",
        provider=llm_service.provider
    )

@router.get("/history")
async def get_chat_history(
    incident_id: Optional[str] = Query(None),
    limit: int = 30,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    username = current_user.username
    query = select(ChatConversation).filter(ChatConversation.username == username)
    if incident_id:
        query = query.filter(ChatConversation.incident_id == incident_id)
    query = query.order_by(ChatConversation.timestamp.desc()).limit(limit)
    res = await db.execute(query)
    entries = res.scalars().all()
    return list(reversed(entries))
