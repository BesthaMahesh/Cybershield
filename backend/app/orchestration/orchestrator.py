import asyncio
import json
import re
import time
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple, Type

from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from backend.app.core.database import AsyncSessionLocal
from backend.app.core.llm import llm_service
from backend.app.governance.guardrails import SecurityGuardrail, record_guardrail_event
from backend.app.integrations.adapters import connectors
from backend.app.mcp.server import issue_mcp_approval_token, map_action_to_mcp_tool, mcp_server
from backend.app.models.audit import AuditLog
from backend.app.models.incident import (
    AgentRun,
    AgentStep,
    ApprovalRecord,
    GeneratedReport,
    Incident,
    IncidentEvent,
    ProposedAction,
)
from backend.app.models.threat_event import SecurityEvent, ThreatAlert, ThreatIntelRecord
from backend.app.rag.engine import rag_engine


def compute_severity_from_score(score: float) -> str:
    norm = score if score > 10 else score * 10
    if norm >= 80:
        return "Critical"
    if norm >= 60:
        return "High"
    if norm >= 40:
        return "Medium"
    return "Low"


class DetectionOutputSchema(BaseModel):
    verdict: str = Field(..., min_length=2, max_length=80)
    confidence: float = Field(..., ge=0.0, le=100.0)
    matched_rules: List[str] = Field(default_factory=list)
    rationale: str = Field(..., min_length=3, max_length=1500)


class InvestigationOutputSchema(BaseModel):
    summary: str = Field(..., min_length=5, max_length=2500)
    cited_evidence_ids: List[str] = Field(default_factory=list)
    timeline_notes: List[str] = Field(default_factory=list)


class RiskRationaleSchema(BaseModel):
    rationale: str = Field(..., min_length=5, max_length=1500)


class ResponseActionProposal(BaseModel):
    action_type: str
    target: str
    title: str
    mitre: str = "T1078"
    justification: str = ""


class ResponseOutputSchema(BaseModel):
    proposed_actions: List[ResponseActionProposal] = Field(default_factory=list)


class ReportNarrativeSchema(BaseModel):
    executive_summary: str = Field(..., min_length=10, max_length=3000)
    recommendations: List[str] = Field(default_factory=list)


_RULE_CATALOG = {
    "user": ("RULE-AUTH-004", "Anomalous Identity & Geo-Velocity Rule", "T1078 - Valid Accounts"),
    "email": ("RULE-MAIL-018", "Inbound Phishing & Spoofing Detection Rule", "T1566 - Phishing"),
    "ip": ("RULE-NET-088", "Suspicious C2 / Perimeter Egress Rule", "T1071 - Application Layer Protocol"),
    "domain": ("RULE-NET-089", "Malicious Domain / DNS Tunneling Rule", "T1071.004 - DNS"),
    "host": ("RULE-EDR-102", "Endpoint Suspicious Execution Rule", "T1486 - Data Encrypted for Impact"),
    "hash": ("RULE-EDR-103", "Malicious Binary File Hash Rule", "T1204 - User Execution"),
}

ALLOWLIST_BY_INDICATOR: Dict[str, set[str]] = {
    "user": {"revoke_session", "restrict_permissions", "reset_credentials"},
    "account": {"revoke_session", "restrict_permissions", "reset_credentials"},
    "identity": {"revoke_session", "restrict_permissions", "reset_credentials"},
    "email": {"quarantine_email", "block_sender"},
    "ip": {"block_ip"},
    "domain": {"block_ip", "block_domain"},
    "host": {"isolate_host", "quarantine_file"},
    "hash": {"isolate_host", "quarantine_file"},
}


class IncidentOrchestrator:
    """
    Real multi-agent orchestrator for CyberShield Incident Command Center.
    Executes Detection -> Investigation -> Risk Assessment -> Response -> Approval Gate -> Recovery -> Reporting.
    """

    def __init__(self):
        self._locks: Dict[str, asyncio.Lock] = {}
        self._subscribers: Dict[str, List[asyncio.Queue]] = {}

    def _get_lock(self, incident_id: str) -> asyncio.Lock:
        if incident_id not in self._locks:
            self._locks[incident_id] = asyncio.Lock()
        return self._locks[incident_id]

    def subscribe(self, incident_id: str) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        self._subscribers.setdefault(incident_id, []).append(q)
        return q

    def unsubscribe(self, incident_id: str, q: asyncio.Queue):
        if incident_id in self._subscribers and q in self._subscribers[incident_id]:
            self._subscribers[incident_id].remove(q)
            if not self._subscribers[incident_id]:
                del self._subscribers[incident_id]

    async def _emit(self, incident_id: str, event_type: str, data: Dict[str, Any], callback=None):
        if callback:
            try:
                await callback(event_type, data)
            except Exception:
                pass
        for q in list(self._subscribers.get(incident_id, [])):
            try:
                await q.put((event_type, data))
            except Exception:
                pass

    async def _call_llm_structured(
        self,
        purpose: str,
        prompt: str,
        system_prompt: str,
        model_cls: Type[BaseModel],
        db: Optional[AsyncSession] = None,
        incident_id: Optional[str] = None,
        agent_step_id: Optional[str] = None,
    ) -> Tuple[Optional[BaseModel], str, Optional[str], int]:
        try:
            res = await llm_service.acall(
                db=db,
                purpose=purpose,
                prompt=prompt,
                system_prompt=system_prompt,
                max_tokens=700,
                temperature=0.1,
                incident_id=incident_id,
                agent_step_id=agent_step_id,
            )
        except Exception as exc:
            return None, "heuristic", str(exc), 0

        if not isinstance(res, dict):
            return None, "heuristic", "Invalid LLM response wrapper", 0

        mode = res.get("mode", "heuristic")
        err = res.get("error")
        tokens = int(res.get("total_tokens") or ((res.get("prompt_tokens") or 0) + (res.get("completion_tokens") or 0)))
        if mode != "llm":
            return None, "heuristic", err or "LLM unavailable", tokens

        parsed = llm_service.parse_json_model(res.get("content", ""), model_cls)
        if parsed is None:
            return None, "heuristic", "LLM output failed schema validation", tokens

        return parsed, "llm", None, tokens

    async def execute_pipeline(
        self,
        incident_id: str,
        session_user: str = "analyst",
        stop_at_approval_gate: bool = True,
        dry_run: bool = False,
        event_callback=None,
    ) -> Dict[str, Any]:
        lock = self._get_lock(incident_id)
        if lock.locked():
            return {
                "incident_id": incident_id,
                "status": "In Progress",
                "message": "Pipeline already executing for this incident.",
            }

        async with lock, AsyncSessionLocal() as db:
            inc_res = await db.execute(select(Incident).filter(Incident.incident_id == incident_id))
            inc = inc_res.scalars().first()
            if not inc:
                raise ValueError(f"Incident {incident_id} not found")

            run_res = await db.execute(
                select(AgentRun).filter(AgentRun.incident_id == incident_id).order_by(AgentRun.created_at.desc())
            )
            run = run_res.scalars().first()
            if not run:
                run = AgentRun(
                    run_id=f"RUN-{incident_id}-1",
                    incident_id=incident_id,
                    status="RUNNING",
                    current_stage="Detection",
                    triggered_by=session_user,
                )
                db.add(run)
                await db.commit()
                await db.refresh(run)

            # Inspect untrusted incident title/description once through guardrails
            inc_text = f"{inc.title or ''} {inc.description or ''}"
            safe_inc, inj_reason = SecurityGuardrail.inspect_untrusted_input(inc_text)
            if not safe_inc:
                await record_guardrail_event(
                    db=db,
                    check_name="prompt_injection",
                    verdict="BLOCK",
                    raw_text=inc_text,
                    username=session_user,
                    details={"surface": "pipeline_incident", "incident_id": incident_id, "reason": inj_reason},
                )
                await db.commit()

            await self._run_detection_agent(db, inc, run, event_callback)
            await self._run_investigation_agent(db, inc, run, event_callback)
            await self._run_risk_agent(db, inc, run, event_callback)
            await self._run_response_agent(db, inc, run, event_callback)
            await self._run_approval_gate(db, inc, run, event_callback)

            if stop_at_approval_gate and inc.status == "Awaiting Approval":
                return {
                    "incident_id": incident_id,
                    "status": "Awaiting Approval",
                    "current_stage": "Approval Gate",
                    "paused_for_human": True,
                    "message": "Pipeline paused at Approval Gate awaiting affirmative human authorization.",
                }

            return {
                "incident_id": incident_id,
                "status": inc.status,
                "current_stage": inc.current_stage,
                "paused_for_human": False,
            }

    async def approve_and_complete_pipeline(
        self,
        incident_id: str,
        action_id: str,
        approved_by: str,
        role: str,
        reason: str = "Authorized by SOC Analyst",
        dry_run: bool = False,
        event_callback=None,
    ) -> Dict[str, Any]:
        from fastapi import HTTPException, status as http_status

        async with AsyncSessionLocal() as db:
            inc = (await db.execute(select(Incident).filter(Incident.incident_id == incident_id))).scalars().first()
            if not inc:
                raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail=f"Incident {incident_id} not found")

            act = (
                await db.execute(
                    select(ProposedAction).filter(
                        ProposedAction.incident_id == incident_id,
                        ProposedAction.action_id == action_id,
                    )
                )
            ).scalars().first()
            if not act:
                raise HTTPException(
                    status_code=http_status.HTTP_404_NOT_FOUND,
                    detail=f"Action {action_id} not found for incident {incident_id}",
                )

            if act.status != "Pending":
                raise HTTPException(
                    status_code=http_status.HTTP_409_CONFLICT,
                    detail=f"Action {action_id} is in state '{act.status}' and cannot be approved.",
                )

            if inc.status != "Awaiting Approval":
                raise HTTPException(
                    status_code=http_status.HTTP_409_CONFLICT,
                    detail=f"Incident {incident_id} is in state '{inc.status}', expected 'Awaiting Approval'.",
                )

            active_run = (
                await db.execute(
                    select(AgentRun).filter(
                        AgentRun.incident_id == incident_id,
                        AgentRun.status == "WAITING_APPROVAL",
                        AgentRun.current_stage == "Approval Gate",
                    )
                )
            ).scalars().first()
            if not active_run:
                raise HTTPException(
                    status_code=http_status.HTTP_409_CONFLICT,
                    detail=f"No active pipeline run paused at Approval Gate for incident {incident_id}.",
                )

            is_critical_blast_radius = (
                act.action_type in {"isolate_host", "isolate_endpoint", "block_subnet"}
                or "offline" in (act.impact or "").lower()
            )
            is_low_blast_radius = (
                act.action_type in {"monitor_only", "enrich_ioc", "add_watchlist"}
                and not act.is_high_impact
            )
            if not dry_run:
                if is_critical_blast_radius and role not in {"security_manager", "ciso_admin", "admin"}:
                    raise HTTPException(
                        status_code=http_status.HTTP_403_FORBIDDEN,
                        detail="Forbidden: Actions with Critical blast radius require Security Manager (security_manager) or CISO (ciso_admin) authorization.",
                    )
                if not is_low_blast_radius and role == "soc_analyst":
                    raise HTTPException(
                        status_code=http_status.HTTP_403_FORBIDDEN,
                        detail="Forbidden: SOC Analysts may only execute dry-runs or low-blast-radius actions. Containment requires Incident Responder or higher.",
                    )

            is_safe_target, target_reason = SecurityGuardrail.validate_action_target(act.action_type, act.target)
            await record_guardrail_event(
                db=db,
                check_name="target_protection",
                verdict="ALLOW" if is_safe_target else "BLOCK",
                raw_text=f"{act.action_type}:{act.target}",
                username=approved_by,
                details={"incident_id": incident_id, "action_id": action_id, "reason": target_reason},
            )
            if not is_safe_target:
                await db.commit()
                raise HTTPException(status_code=http_status.HTTP_403_FORBIDDEN, detail=target_reason)

            mcp_tool_name, mcp_args = map_action_to_mcp_tool(act.action_type, act.target)

            if dry_run:
                sim_res = mcp_server.simulate(mcp_tool_name, mcp_args)
                db.add(
                    ApprovalRecord(
                        approval_id=f"DRY-{incident_id}-{uuid.uuid4().hex[:6]}",
                        incident_id=incident_id,
                        action_id=action_id,
                        approved_by=approved_by,
                        role=role,
                        reason=reason,
                        is_dry_run=True,
                        mode="dry_run",
                        status="DRY_RUN",
                        timestamp=datetime.utcnow(),
                    )
                )
                db.add(
                    AuditLog(
                        event_type="ACTION_DRY_RUN",
                        actor=approved_by,
                        role=role,
                        action=f"Simulated containment action {action_id} for {incident_id} (Target: {act.target})",
                        resource=action_id,
                        status="DRY_RUN",
                        details={"dry_run": True, "simulation_only": True, "reason": reason, "target": act.target},
                    )
                )
                await db.commit()
                return {
                    "status": inc.status,
                    "dry_run": True,
                    "simulation_only": True,
                    "message": f"Simulation completed for {action_id}. No state mutated.",
                    "simulation_result": sim_res,
                    "target": act.target,
                    "risk_score": inc.risk_score,
                    "already_approved": False,
                }

            mcp_approval_token = issue_mcp_approval_token(
                action_id=action_id,
                incident_id=incident_id,
                tool_name=mcp_tool_name,
                arguments=mcp_args,
                approver=approved_by,
            )

            # Apply containment against stateful simulated adapter
            adapter_res = connectors.apply_containment(act.action_type, act.target)

            act.status = "Executed"
            active_run.status = "RESUMED"

            db.add(
                ApprovalRecord(
                    approval_id=f"APPR-{incident_id}-{uuid.uuid4().hex[:6]}",
                    incident_id=incident_id,
                    action_id=action_id,
                    approved_by=approved_by,
                    role=role,
                    reason=reason,
                    is_dry_run=False,
                    mode="execute",
                    status="APPROVED",
                    timestamp=datetime.utcnow(),
                )
            )
            db.add(
                AuditLog(
                    event_type="ACTION_APPROVED",
                    actor=approved_by,
                    role=role,
                    action=f"Approved containment action {action_id} for {incident_id} (Target: {act.target})",
                    resource=action_id,
                    status="SUCCESS",
                    details={"dry_run": False, "reason": reason, "target": act.target, "adapter": adapter_res},
                )
            )

            inc.status = "Contained"
            inc.current_stage = "Response"
            inc.updated_at = datetime.utcnow()
            await db.commit()

            if event_callback:
                await event_callback(
                    "step_complete",
                    {
                        "stage": "Approval Gate",
                        "status": "Contained",
                        "action_id": action_id,
                        "approved_by": approved_by,
                    },
                )

        asyncio.create_task(
            self._run_staged_post_approval_lifecycle(
                incident_id=incident_id,
                action_id=action_id,
                approved_by=approved_by,
                role=role,
                dry_run=False,
                event_callback=event_callback,
            )
        )

        return {
            "status": "Contained",
            "dry_run": False,
            "simulation_only": False,
            "mcp_approval_token": mcp_approval_token,
            "adapter_mode": "Simulated adapter",
            "message": f"Action {action_id} authorized. Containment enforced, progressing to recovery verification.",
            "already_approved": False,
        }

    async def _run_staged_post_approval_lifecycle(
        self,
        incident_id: str,
        action_id: str,
        approved_by: str,
        role: str,
        dry_run: bool = False,
        event_callback=None,
    ):
        async with AsyncSessionLocal() as db:
            inc = (await db.execute(select(Incident).filter(Incident.incident_id == incident_id))).scalars().first()
            if not inc:
                return

            act = (
                await db.execute(
                    select(ProposedAction).filter(
                        ProposedAction.incident_id == incident_id,
                        ProposedAction.action_id == action_id,
                    )
                )
            ).scalars().first()
            run = (await db.execute(select(AgentRun).filter(AgentRun.incident_id == incident_id))).scalars().first()

            inc.status = "Recovering"
            inc.current_stage = "Recovery"
            inc.updated_at = datetime.utcnow()

            db.add(
                AuditLog(
                    event_type="RECOVERY_INITIATED",
                    actor="Recovery Agent",
                    role="system_agent",
                    action=f"Initiated post-containment verification checks for {incident_id}",
                    resource=incident_id,
                    status="SUCCESS",
                    details={"target": act.target if act else incident_id, "adapter_mode": "Simulated adapter"},
                )
            )
            await db.commit()

            if event_callback:
                await event_callback("stage_change", {"stage": "Recovery", "status": "Recovering"})

            recovery_ok = await self._run_recovery_agent(db, inc, run, act, dry_run, event_callback)
            if not recovery_ok:
                # Hold in Recovering when verification fails
                return

            await self._run_reporting_agent(db, inc, run, act, approved_by, event_callback)

            inc.status = "Resolved"
            inc.current_stage = "Reporting"
            inc.updated_at = datetime.utcnow()
            if run:
                run.status = "COMPLETED"
                run.current_stage = "Reporting"

            db.add(
                AuditLog(
                    event_type="INCIDENT_RESOLVED",
                    actor="Reporting Agent",
                    role="system_agent",
                    action=f"Incident {incident_id} contained, verified, and resolved",
                    resource=incident_id,
                    status="SUCCESS",
                    details={"incident_id": incident_id},
                )
            )
            await db.commit()

            if event_callback:
                await event_callback("stage_change", {"stage": "Reporting", "status": "Resolved"})

    async def _run_detection_agent(self, db: AsyncSession, inc: Incident, run: AgentRun, callback):
        t0 = time.perf_counter()
        step_id = f"STEP-{inc.incident_id}-DETECTION"
        step = (await db.execute(select(AgentStep).filter(AgentStep.step_id == step_id))).scalars().first()
        if not step:
            step = AgentStep(
                step_id=step_id,
                run_id=run.run_id if run else f"RUN-{inc.incident_id}-1",
                incident_id=inc.incident_id,
                agent_name="Detection Agent",
                status="Running",
                started_at=datetime.utcnow(),
            )
            db.add(step)
        else:
            step.status = "Running"
            step.started_at = datetime.utcnow()

        inc.current_stage = "Detection"
        inc.status = "Investigating"
        await db.commit()
        await self._emit(inc.incident_id, "step_start", {"stage": "Detection", "agent": "Detection Agent"}, callback)

        ind_type = (inc.indicator_type or "ip").lower()
        ind_val = (inc.indicator_value or "").strip()

        ti_record = (
            await db.execute(select(ThreatIntelRecord).filter(ThreatIntelRecord.ioc_value == ind_val))
        ).scalars().first()

        t_q0 = time.perf_counter()
        events_q = await db.execute(
            select(SecurityEvent).filter(
                or_(
                    SecurityEvent.source_ip == ind_val,
                    SecurityEvent.destination_ip == ind_val,
                    SecurityEvent.user_identity == ind_val,
                    SecurityEvent.affected_asset == (inc.affected_host or ind_val),
                )
            ).limit(10)
        )
        matched_events = events_q.scalars().all()
        query_ms = max(1, int((time.perf_counter() - t_q0) * 1000))

        rule_id, rule_name, default_mitre = _RULE_CATALOG.get(
            ind_type, ("RULE-GEN-001", "Security Telemetry Correlation Rule", "T1078 - Valid Accounts")
        )

        prompt = (
            f"Analyze security incident {inc.incident_id}:\n"
            f"Title: {SecurityGuardrail.mask_sensitive_pii(inc.title)}\n"
            f"Description: {SecurityGuardrail.mask_sensitive_pii(inc.description or '')}\n"
            f"Source: {inc.source}, Indicator: ({ind_type}) {ind_val}, Host: {inc.affected_host or 'Unknown'}\n"
            f"Matched DB Events: {len(matched_events)}, ThreatIntel reputation: {ti_record.reputation if ti_record else 'Unknown'}\n"
            f"Return JSON with keys: verdict, confidence (0-100), matched_rules (list of strings), rationale."
        )
        parsed, mode, err, tokens = await self._call_llm_structured(
            purpose="detection_agent",
            prompt=prompt,
            system_prompt="You are CyberShield Detection Agent. Respond ONLY in JSON matching the requested schema.",
            model_cls=DetectionOutputSchema,
            db=db,
            incident_id=inc.incident_id,
            agent_step_id=step.step_id,
        )

        if parsed:
            verdict = parsed.verdict
            conf = float(parsed.confidence)
            rules_list = parsed.matched_rules or [rule_id]
            rationale = parsed.rationale
        else:
            rep = (ti_record.reputation if ti_record else "UNKNOWN").upper()
            conf = float(ti_record.confidence_score) if ti_record and ti_record.confidence_score else (75.0 if matched_events else 60.0)
            verdict = "Confirmed Malicious" if rep == "MALICIOUS" else ("Suspicious Activity" if rep == "SUSPICIOUS" or matched_events else "Needs Triage")
            rules_list = [rule_id]
            rationale = f"Deterministic detection on {inc.source} ({ind_type}={ind_val}): matched {len(matched_events)} telemetry events; threat intel={rep}."

        duration = max(1, int((time.perf_counter() - t0) * 1000))
        step.status = "Completed"
        step.duration_ms = duration
        step.token_count = tokens
        step.tools_called = [
            {
                "tool_name": "query_security_events_db",
                "input_summary": f"indicator={ind_val}",
                "output_summary": f"Found {len(matched_events)} DB events",
                "duration_ms": query_ms,
            },
            {
                "tool_name": "lookup_threat_intel_db",
                "input_summary": f"ioc={ind_val}",
                "output_summary": f"Reputation={ti_record.reputation if ti_record else 'Unknown'}",
                "duration_ms": 1,
            },
        ]
        step.input_summary = f"Analyzed telemetry from {inc.source} for {ind_type}:{ind_val}"
        step.output_summary = f"{verdict} ({conf:.1f}% confidence) · Mode: {mode}"
        step.output_data = {
            "mode": mode,
            "error": err,
            "verdict": verdict,
            "confidence": round(conf, 1),
            "matched_rules": [{"rule_id": r, "name": rule_name, "mitre": default_mitre} for r in rules_list],
            "rationale": rationale,
            "raw_evidence_count": len(matched_events),
        }
        step.completed_at = datetime.utcnow()
        inc.current_stage = "Investigation"
        await db.commit()
        await self._emit(inc.incident_id, "step_complete", {"stage": "Detection", "agent": "Detection Agent", "output": step.output_data}, callback)

    async def _run_investigation_agent(self, db: AsyncSession, inc: Incident, run: AgentRun, callback):
        t0 = time.perf_counter()
        step_id = f"STEP-{inc.incident_id}-INVESTIGATION"
        step = (await db.execute(select(AgentStep).filter(AgentStep.step_id == step_id))).scalars().first()
        if not step:
            step = AgentStep(
                step_id=step_id,
                run_id=run.run_id if run else f"RUN-{inc.incident_id}-1",
                incident_id=inc.incident_id,
                agent_name="Investigation Agent",
                status="Running",
                started_at=datetime.utcnow(),
            )
            db.add(step)
        else:
            step.status = "Running"
            step.started_at = datetime.utcnow()

        inc.current_stage = "Investigation"
        await db.commit()
        await self._emit(inc.incident_id, "step_start", {"stage": "Investigation", "agent": "Investigation Agent"}, callback)

        ind_type = (inc.indicator_type or "ip").lower()
        ind_val = (inc.indicator_value or "").strip()

        ti_record = (await db.execute(select(ThreatIntelRecord).filter(ThreatIntelRecord.ioc_value == ind_val))).scalars().first()
        actor_name = ti_record.threat_actor if (ti_record and ti_record.threat_actor) else "Unattributed"

        evts = (
            await db.execute(
                select(SecurityEvent).filter(
                    or_(
                        SecurityEvent.source_ip == ind_val,
                        SecurityEvent.destination_ip == ind_val,
                        SecurityEvent.user_identity == ind_val,
                        SecurityEvent.affected_asset == (inc.affected_host or ind_val),
                    )
                ).limit(10)
            )
        ).scalars().all()

        alerts = (
            await db.execute(
                select(ThreatAlert).filter(
                    or_(
                        ThreatAlert.affected_asset == (inc.affected_host or ind_val),
                        ThreatAlert.affected_asset == ind_val,
                    )
                ).limit(10)
            )
        ).scalars().all()

        rag_res = await rag_engine.query(db=db, query_text=f"{inc.title} {ind_type} {inc.description or ''}", min_freshness=0.3)

        retrieved_evidence: Dict[str, str] = {}
        evidence_rows: List[Dict[str, Any]] = []
        for e in evts:
            detail = SecurityGuardrail.mask_sensitive_pii(f"{e.event_type} (source={e.source}, payload={json.dumps(e.raw_payload or {})})")
            retrieved_evidence[e.event_id] = detail
            evidence_rows.append({"evidence_id": e.event_id, "source": e.source, "detail": detail})
        for a in alerts:
            detail = SecurityGuardrail.mask_sensitive_pii(f"{a.threat_type} on {a.affected_asset}")
            retrieved_evidence[a.alert_id] = detail
            evidence_rows.append({"evidence_id": a.alert_id, "source": "Alert", "detail": detail})
        if ti_record:
            ti_eid = f"TI-{ti_record.id}"
            detail = f"ThreatIntel {ti_record.ioc_value}: reputation={ti_record.reputation}, actor={actor_name}"
            retrieved_evidence[ti_eid] = detail
            evidence_rows.append({"evidence_id": ti_eid, "source": "Threat Intel", "detail": detail})
        for c in rag_res.get("citations", []):
            doc_id = str(c.get("document_id") or c.get("document") or "")
            if doc_id:
                retrieved_evidence[doc_id] = f"Playbook {c.get('title', doc_id)}"

        entities = []
        if ind_val:
            entities.append({"type": ind_type, "value": ind_val, "role": "Primary Indicator"})
        if inc.affected_host:
            entities.append({"type": "host", "value": inc.affected_host, "role": "Affected Host"})

        prompt = (
            f"Summarize ONLY the retrieved evidence for {inc.incident_id} ({inc.title}).\n"
            f"Valid evidence IDs and descriptions: {json.dumps(retrieved_evidence)}\n"
            f"Return JSON with: summary, cited_evidence_ids (ONLY IDs from the provided map), timeline_notes."
        )
        parsed, mode, err, tokens = await self._call_llm_structured(
            purpose="investigation_agent",
            prompt=prompt,
            system_prompt="You are CyberShield Investigation Agent. Cite ONLY provided evidence IDs.",
            model_cls=InvestigationOutputSchema,
            db=db,
            incident_id=inc.incident_id,
            agent_step_id=step.step_id,
        )

        valid_ids = set(retrieved_evidence.keys())
        if parsed:
            supported_citations = [eid for eid in parsed.cited_evidence_ids if eid in valid_ids]
            summary_text = parsed.summary
            notes = parsed.timeline_notes or [f"Correlated {len(evidence_rows)} DB evidence item(s) for {ind_val}"]
        else:
            supported_citations = list(valid_ids)
            summary_text = (
                f"Correlated {len(evts)} telemetry event(s) and {len(alerts)} alert(s) for "
                f"{ind_type} '{ind_val}' ({inc.source}). Attribution: {actor_name}."
            )
            notes = [f"Investigated {ind_type} indicator {ind_val} from {inc.source}"]
            for ev in evidence_rows[:3]:
                notes.append(f"[{ev['evidence_id']}] {ev['detail'][:140]}")

        base_time = inc.created_at or datetime.utcnow()
        timeline_items = []
        for idx, note in enumerate(notes[:5]):
            ts = base_time + timedelta(seconds=(idx + 1) * 5)
            timeline_items.append(
                {
                    "time": ts.strftime("%H:%M"),
                    "timestamp": ts.isoformat() + "Z",
                    "event": note,
                    "agent": "Investigation Agent",
                }
            )
            db.add(
                IncidentEvent(
                    incident_id=inc.incident_id,
                    time=ts.strftime("%H:%M"),
                    timestamp=ts,
                    event=note,
                    agent="Investigation Agent",
                    source=inc.source,
                    details={"cited_evidence_ids": supported_citations},
                )
            )

        inc.timeline = timeline_items
        inc.ai_investigation_summary = summary_text

        duration = max(1, int((time.perf_counter() - t0) * 1000))
        step.status = "Completed"
        step.duration_ms = duration
        step.token_count = tokens
        step.tools_called = [
            {
                "tool_name": "query_related_telemetry",
                "input_summary": f"indicator={ind_val}",
                "output_summary": f"{len(evts)} events, {len(alerts)} alerts",
                "duration_ms": max(1, duration // 2),
            },
            {
                "tool_name": "rag_playbook_search",
                "input_summary": f"query={inc.title[:40]}",
                "output_summary": f"{len(rag_res.get('citations', []))} playbooks matched",
                "duration_ms": max(1, duration // 2),
            },
        ]
        step.input_summary = f"Correlated DB telemetry and RAG playbooks for {ind_val}"
        step.output_summary = f"Cited {len(supported_citations)} verified evidence item(s) · Mode: {mode}"
        step.output_data = {
            "mode": mode,
            "error": err,
            "entities": entities,
            "evidence": evidence_rows,
            "cited_evidence_ids": supported_citations,
            "attack_timeline": timeline_items,
            "evidence_count": len(evidence_rows),
            "threat_actor": actor_name,
        }
        step.completed_at = datetime.utcnow()
        inc.current_stage = "Risk Assessment"
        await db.commit()
        await self._emit(inc.incident_id, "step_complete", {"stage": "Investigation", "agent": "Investigation Agent", "output": step.output_data}, callback)

    async def _run_risk_agent(self, db: AsyncSession, inc: Incident, run: AgentRun, callback):
        t0 = time.perf_counter()
        step_id = f"STEP-{inc.incident_id}-RISK"
        step = (await db.execute(select(AgentStep).filter(AgentStep.step_id == step_id))).scalars().first()
        if not step:
            step = AgentStep(
                step_id=step_id,
                run_id=run.run_id if run else f"RUN-{inc.incident_id}-1",
                incident_id=inc.incident_id,
                agent_name="Risk Assessment Agent",
                status="Running",
                started_at=datetime.utcnow(),
            )
            db.add(step)
        else:
            step.status = "Running"
            step.started_at = datetime.utcnow()

        inc.current_stage = "Risk Assessment"
        await db.commit()
        await self._emit(inc.incident_id, "step_start", {"stage": "Risk Assessment", "agent": "Risk Assessment Agent"}, callback)

        ind_type = (inc.indicator_type or "ip").lower()
        ind_val = (inc.indicator_value or "").strip()
        host_lower = (inc.affected_host or "").lower()

        ti_record = (await db.execute(select(ThreatIntelRecord).filter(ThreatIntelRecord.ioc_value == ind_val))).scalars().first()
        related_events_count = (
            await db.execute(
                select(func.count(SecurityEvent.id)).filter(
                    or_(
                        SecurityEvent.source_ip == ind_val,
                        SecurityEvent.destination_ip == ind_val,
                        SecurityEvent.affected_asset == (inc.affected_host or ind_val),
                    )
                )
            )
        ).scalar() or 0

        # Deterministic 0-25 scoring per factor from stored DB records only
        if inc.affected_host:
            asset_criticality = 24 if any(k in host_lower for k in ("dc", "srv", "db", "prod")) else 18
        else:
            asset_criticality = 10  # Unknown / missing host

        if ind_type in {"user", "account", "identity"}:
            user_privilege = 24 if any(k in ind_val.lower() for k in ("admin", "root", "ciso")) else 16
        else:
            user_privilege = 10  # Unknown / non-identity incident

        if ti_record:
            rep = (ti_record.reputation or "").upper()
            threat_intel = 24 if rep == "MALICIOUS" else (18 if rep == "SUSPICIOUS" else 6)
        else:
            threat_intel = 12  # Unknown threat intel

        blast_radius = min(25, 10 + int(related_events_count) * 4 + (5 if inc.affected_host else 0))

        breakdown = {
            "asset_criticality": asset_criticality,
            "user_privilege": user_privilege,
            "threat_intel": threat_intel,
            "blast_radius": blast_radius,
        }
        risk_score = float(sum(breakdown.values()))
        computed_sev = compute_severity_from_score(risk_score)

        prompt = (
            f"Explain deterministic risk score {risk_score}/100 ({computed_sev}) for {inc.incident_id}: "
            f"breakdown={json.dumps(breakdown)}, host={inc.affected_host or 'Unknown'}, indicator={ind_type}:{ind_val}. "
            f"Return JSON: {{\"rationale\": \"...\"}}."
        )
        parsed, mode, err, tokens = await self._call_llm_structured(
            purpose="risk_agent",
            prompt=prompt,
            system_prompt="You are CyberShield Risk Assessment Agent. Write rationale JSON only.",
            model_cls=RiskRationaleSchema,
            db=db,
            incident_id=inc.incident_id,
            agent_step_id=step.step_id,
        )

        explanation = (
            parsed.rationale
            if parsed
            else (
                f"Deterministic risk score {int(risk_score)}/100 ({computed_sev}): "
                f"asset_criticality={asset_criticality}/25 ({'Host ' + inc.affected_host if inc.affected_host else 'Unknown host'}), "
                f"user_privilege={user_privilege}/25 ({ind_val if ind_type in {'user','account','identity'} else 'Unknown'}), "
                f"threat_intel={threat_intel}/25, blast_radius={blast_radius}/25."
            )
        )

        inc.risk_score = risk_score
        inc.severity = computed_sev
        inc.risk_breakdown = breakdown
        inc.risk_explanation = explanation

        duration = max(1, int((time.perf_counter() - t0) * 1000))
        step.status = "Completed"
        step.duration_ms = duration
        step.token_count = tokens
        step.tools_called = [
            {
                "tool_name": "deterministic_risk_matrix",
                "input_summary": f"events={related_events_count}, host={inc.affected_host or 'Unknown'}",
                "output_summary": f"Score={int(risk_score)}/100 ({computed_sev})",
                "duration_ms": duration,
            }
        ]
        step.input_summary = f"Deterministic risk scoring for {inc.incident_id}"
        step.output_summary = f"{computed_sev} ({int(risk_score)}/100) · Mode: {mode}"
        step.output_data = {
            "mode": mode,
            "error": err,
            "risk_score": risk_score,
            "severity": computed_sev,
            "breakdown": breakdown,
            "explanation": explanation,
        }
        step.completed_at = datetime.utcnow()
        inc.current_stage = "Response"
        await db.commit()
        await self._emit(inc.incident_id, "step_complete", {"stage": "Risk Assessment", "agent": "Risk Assessment Agent", "output": step.output_data}, callback)

    async def _run_response_agent(self, db: AsyncSession, inc: Incident, run: AgentRun, callback):
        t0 = time.perf_counter()
        step_id = f"STEP-{inc.incident_id}-RESPONSE"
        step = (await db.execute(select(AgentStep).filter(AgentStep.step_id == step_id))).scalars().first()
        if not step:
            step = AgentStep(
                step_id=step_id,
                run_id=run.run_id if run else f"RUN-{inc.incident_id}-1",
                incident_id=inc.incident_id,
                agent_name="Response Agent",
                status="Running",
                started_at=datetime.utcnow(),
            )
            db.add(step)
        else:
            step.status = "Running"
            step.started_at = datetime.utcnow()

        inc.current_stage = "Response"
        await db.commit()
        await self._emit(inc.incident_id, "step_start", {"stage": "Response", "agent": "Response Agent"}, callback)

        ind_type = (inc.indicator_type or "ip").lower()
        ind_val = (inc.indicator_value or "").strip()
        affected_host = inc.affected_host

        allowed = set(ALLOWLIST_BY_INDICATOR.get(ind_type, {"block_ip"}))
        if affected_host and ind_type in {"ip", "domain"}:
            allowed.add("isolate_host")

        prompt = (
            f"Propose containment actions for {inc.incident_id} (indicator_type={ind_type}, value={ind_val}, host={affected_host or 'None'}).\n"
            f"Allowed action_types: {sorted(allowed)}. Return JSON with key 'proposed_actions' (list of {{action_type, target, title, mitre, justification}})."
        )
        parsed, mode, err, tokens = await self._call_llm_structured(
            purpose="response_agent",
            prompt=prompt,
            system_prompt="You are CyberShield Response Agent. Propose ONLY actions from allowed action_types.",
            model_cls=ResponseOutputSchema,
            db=db,
            incident_id=inc.incident_id,
            agent_step_id=step.step_id,
        )

        existing_acts = {
            a.action_id: a
            for a in (await db.execute(select(ProposedAction).filter(ProposedAction.incident_id == inc.incident_id))).scalars().all()
        }

        validated_proposals: List[ResponseActionProposal] = []
        valid_targets = {t for t in (ind_val, affected_host) if t}
        if parsed and parsed.proposed_actions:
            for item in parsed.proposed_actions:
                if item.action_type in allowed and (not valid_targets or item.target in valid_targets):
                    validated_proposals.append(item)

        if not validated_proposals:
            if ind_type in {"user", "account", "identity"}:
                validated_proposals.append(
                    ResponseActionProposal(
                        action_type="revoke_session",
                        target=ind_val or "unknown-user",
                        title=f"Revoke active sessions & require MFA for {ind_val}",
                        mitre="T1078 - Valid Accounts",
                        justification=f"Identity compromise containment under allowlist for {ind_type}.",
                    )
                )
            elif ind_type == "email":
                validated_proposals.append(
                    ResponseActionProposal(
                        action_type="quarantine_email",
                        target=ind_val or "unknown-sender",
                        title=f"Quarantine messages & block sender {ind_val}",
                        mitre="T1566 - Phishing",
                        justification="Phishing containment under allowlist for email indicator.",
                    )
                )
            elif ind_type in {"ip", "domain"}:
                validated_proposals.append(
                    ResponseActionProposal(
                        action_type="block_ip",
                        target=ind_val or "unknown-ip",
                        title=f"Block perimeter egress to {ind_val}",
                        mitre="T1071 - Application Layer Protocol",
                        justification="Perimeter C2 egress block under allowlist.",
                    )
                )
                if affected_host:
                    validated_proposals.append(
                        ResponseActionProposal(
                            action_type="isolate_host",
                            target=affected_host,
                            title=f"Isolate host {affected_host}",
                            mitre="T1071 - Application Layer Protocol",
                            justification=f"Endpoint {affected_host} linked to {ind_val}.",
                        )
                    )
            else:
                host_target = affected_host or ind_val or "unknown-host"
                validated_proposals.append(
                    ResponseActionProposal(
                        action_type="isolate_host",
                        target=host_target,
                        title=f"Isolate host {host_target} via EDR",
                        mitre="T1486 - Data Encrypted for Impact",
                        justification="Host isolation under allowlist.",
                    )
                )

        actions_saved: List[ProposedAction] = []
        for idx, prop in enumerate(validated_proposals, start=1):
            aid = f"ACT-{inc.incident_id}-{str(idx).zfill(2)}"
            if aid in existing_acts:
                actions_saved.append(existing_acts[aid])
            else:
                act = ProposedAction(
                    action_id=aid,
                    incident_id=inc.incident_id,
                    action_title=prop.title,
                    action_type=prop.action_type,
                    target=prop.target,
                    tool_mechanism="Via Simulated Security Adapter (MCP)",
                    impact="Host offline isolation" if prop.action_type == "isolate_host" else "Targeted containment action",
                    confidence=round(float(inc.risk_score or 75.0), 1),
                    mitre_technique=prop.mitre,
                    justification=prop.justification or prop.title,
                    status="Pending",
                    is_high_impact=prop.action_type in {"isolate_host", "block_ip", "revoke_session", "quarantine_email", "block_subnet"},
                )
                db.add(act)
                actions_saved.append(act)

        duration = max(1, int((time.perf_counter() - t0) * 1000))
        step.status = "Completed"
        step.duration_ms = duration
        step.token_count = tokens
        step.tools_called = [
            {
                "tool_name": "response_allowlist_validator",
                "input_summary": f"indicator_type={ind_type}, allowed={sorted(allowed)}",
                "output_summary": f"Validated {len(actions_saved)} action(s)",
                "duration_ms": duration,
            }
        ]
        step.input_summary = f"Allowlist-validated containment planning for {ind_type}:{ind_val}"
        step.output_summary = f"Prepared {len(actions_saved)} action(s) · Mode: {mode}"
        step.output_data = {
            "mode": mode,
            "error": err,
            "adapter_mode": "Simulated adapter",
            "actions": [
                {
                    "action_id": a.action_id,
                    "title": a.action_title,
                    "type": a.action_type,
                    "target": a.target,
                    "mitre": a.mitre_technique,
                    "is_high_impact": a.is_high_impact,
                }
                for a in actions_saved
            ],
        }
        step.completed_at = datetime.utcnow()
        inc.current_stage = "Approval Gate"
        await db.commit()
        await self._emit(inc.incident_id, "step_complete", {"stage": "Response", "agent": "Response Agent", "output": step.output_data}, callback)

    async def _run_approval_gate(self, db: AsyncSession, inc: Incident, run: AgentRun, callback):
        t0 = time.perf_counter()
        step_id = f"STEP-{inc.incident_id}-APPROVAL-GATE"
        step = (await db.execute(select(AgentStep).filter(AgentStep.step_id == step_id))).scalars().first()
        if not step:
            step = AgentStep(
                step_id=step_id,
                run_id=run.run_id if run else f"RUN-{inc.incident_id}-1",
                incident_id=inc.incident_id,
                agent_name="Approval Gate",
                status="Waiting for human",
                started_at=datetime.utcnow(),
            )
            db.add(step)
        else:
            step.status = "Waiting for human"

        inc.status = "Awaiting Approval"
        inc.current_stage = "Approval Gate"
        if run:
            run.status = "WAITING_APPROVAL"
            run.current_stage = "Approval Gate"

        step.duration_ms = max(1, int((time.perf_counter() - t0) * 1000))
        step.tools_called = [
            {"tool_name": "human_gatekeeper", "input_summary": "policy_gate", "output_summary": "Waiting for approval", "duration_ms": 1}
        ]
        step.input_summary = "Containment requires affirmative human operator sign-off"
        step.output_summary = "Pipeline paused at Approval Gate"
        step.output_data = {
            "authorized_roles": ["incident_responder", "security_manager", "ciso_admin"],
            "requires_affirmative_action": True,
            "dry_run_available": True,
        }
        await db.commit()
        await self._emit(
            inc.incident_id,
            "pipeline_paused",
            {"stage": "Approval Gate", "status": "Awaiting Approval", "message": "Pipeline paused: awaiting approval"},
            callback,
        )

    async def _run_recovery_agent(
        self,
        db: AsyncSession,
        inc: Incident,
        run: AgentRun,
        act: Optional[ProposedAction],
        dry_run: bool,
        callback,
    ) -> bool:
        t0 = time.perf_counter()
        step_id = f"STEP-{inc.incident_id}-RECOVERY"
        step = (await db.execute(select(AgentStep).filter(AgentStep.step_id == step_id))).scalars().first()
        if not step:
            step = AgentStep(
                step_id=step_id,
                run_id=run.run_id if run else f"RUN-{inc.incident_id}-1",
                incident_id=inc.incident_id,
                agent_name="Recovery Agent",
                status="Running",
                started_at=datetime.utcnow(),
            )
            db.add(step)
        else:
            step.status = "Running"
            step.started_at = datetime.utcnow()

        inc.current_stage = "Recovery"
        inc.status = "Recovering"
        await db.commit()
        await self._emit(inc.incident_id, "step_start", {"stage": "Recovery", "agent": "Recovery Agent"}, callback)

        action_type = act.action_type if act else "block_ip"
        target_name = act.target if act else (inc.indicator_value or "unknown-target")

        verifications = connectors.verify_state(action_type, target_name)
        all_passed = all(v.get("status") == "PASS" for v in verifications)

        duration = max(1, int((time.perf_counter() - t0) * 1000))
        step.duration_ms = duration
        step.tools_called = [
            {
                "tool_name": "adapter_state_verifier",
                "input_summary": f"action_type={action_type}, target={target_name}",
                "output_summary": "All checks PASS" if all_passed else "Verification FAIL",
                "duration_ms": duration,
            }
        ]
        step.input_summary = f"Verified simulated adapter state for {action_type}:{target_name}"
        step.output_data = {
            "adapter_mode": "Simulated adapter",
            "verification_checks": verifications,
            "containment_verified": all_passed,
        }

        if not all_passed:
            step.status = "Failed"
            step.output_summary = "Recovery verification FAILED; incident held in Recovering state"
            inc.status = "Recovering"
            inc.current_stage = "Recovery"

            db.add(
                ThreatAlert(
                    alert_id=f"ALT-RECFAIL-{uuid.uuid4().hex[:6].upper()}",
                    threat_type=f"Recovery Verification Failed for {inc.incident_id}",
                    affected_asset=target_name,
                    indicators=[target_name],
                    severity="High",
                    confidence=95.0,
                    mitre_technique="T1078",
                    evidence=[{"source": "Recovery Agent", "detail": json.dumps(verifications)}],
                    created_at=datetime.utcnow(),
                )
            )
            db.add(
                AuditLog(
                    event_type="RECOVERY_FAILED",
                    actor="Recovery Agent",
                    role="system_agent",
                    action=f"Recovery checks failed for {inc.incident_id} target={target_name}",
                    resource=inc.incident_id,
                    status="FAILED",
                    details={"checks": verifications, "adapter_mode": "Simulated adapter"},
                )
            )
            await db.commit()
            await self._emit(inc.incident_id, "step_failed", {"stage": "Recovery", "agent": "Recovery Agent", "output": step.output_data}, callback)
            return False

        step.status = "Completed"
        step.output_summary = "All adapter state verification checks PASSED (Simulated adapter)"
        step.completed_at = datetime.utcnow()
        inc.current_stage = "Reporting"
        await db.commit()
        await self._emit(inc.incident_id, "step_complete", {"stage": "Recovery", "agent": "Recovery Agent", "output": step.output_data}, callback)
        return True

    async def _run_reporting_agent(self, db: AsyncSession, inc: Incident, run: AgentRun, act: Optional[ProposedAction], approved_by: str, callback):
        t0 = time.perf_counter()
        step_id = f"STEP-{inc.incident_id}-REPORTING"
        step = (await db.execute(select(AgentStep).filter(AgentStep.step_id == step_id))).scalars().first()
        if not step:
            step = AgentStep(
                step_id=step_id,
                run_id=run.run_id if run else f"RUN-{inc.incident_id}-1",
                incident_id=inc.incident_id,
                agent_name="Reporting Agent",
                status="Running",
                started_at=datetime.utcnow(),
            )
            db.add(step)
        else:
            step.status = "Running"
            step.started_at = datetime.utcnow()

        inc.current_stage = "Reporting"
        await db.commit()
        await self._emit(inc.incident_id, "step_start", {"stage": "Reporting", "agent": "Reporting Agent"}, callback)

        events = (
            await db.execute(select(IncidentEvent).filter(IncidentEvent.incident_id == inc.incident_id).order_by(IncidentEvent.timestamp.asc()))
        ).scalars().all()
        target_name = act.target if act else (inc.indicator_value or "Unknown")
        action_name = act.action_title if act else "Containment action"

        prompt = (
            f"Draft incident report summary grounded strictly in stored fields for {inc.incident_id}: "
            f"title={inc.title}, severity={inc.severity}, risk_score={inc.risk_score}, target={target_name}, approved_by={approved_by}. "
            f"Return JSON with executive_summary and recommendations (list)."
        )
        parsed, mode, err, tokens = await self._call_llm_structured(
            purpose="reporting_agent",
            prompt=prompt,
            system_prompt="You are CyberShield Reporting Agent. Summarize only stored facts.",
            model_cls=ReportNarrativeSchema,
            db=db,
            incident_id=inc.incident_id,
            agent_step_id=step.step_id,
        )

        exec_summary = (
            parsed.executive_summary
            if parsed
            else f"Incident {inc.incident_id} ({inc.title}) scored {inc.risk_score or 'N/A'}/100 ({inc.severity}) and completed action '{action_name}' targeting {target_name}."
        )
        recs = parsed.recommendations if (parsed and parsed.recommendations) else [f"Verify ongoing monitoring for {target_name}", "Review least-privilege access controls"]

        markdown_report = (
            f"# Incident Report: {inc.incident_id}\n\n"
            f"- **Title:** {inc.title}\n"
            f"- **Severity / Risk:** {inc.severity} ({inc.risk_score or '--'}/100)\n"
            f"- **Indicator:** `{inc.indicator_value}` ({inc.indicator_type})\n"
            f"- **Approved By:** {approved_by}\n\n"
            f"## Executive Summary\n{exec_summary}\n\n"
            f"## Event Timeline\n"
            f"| Timestamp | Source | Event |\n| :--- | :--- | :--- |\n"
        )
        for ev in events:
            ts_str = ev.timestamp.isoformat() + "Z" if ev.timestamp else "N/A"
            markdown_report += f"| {ts_str} | {ev.source} | {ev.event} |\n"

        rep_count = (await db.execute(select(func.count(GeneratedReport.id)))).scalar() or 0
        rep = GeneratedReport(
            report_id=f"REP-2026-{str(rep_count + 1).zfill(3)}",
            incident_id=inc.incident_id,
            title=f"Incident Analysis Report: {inc.incident_id}",
            executive_summary=exec_summary,
            severity=inc.severity or "Medium",
            risk_score=float(inc.risk_score or 0.0),
            verified_evidence=[inc.indicator_value] if inc.indicator_value else (inc.affected_assets or inc.indicators or ["Verified telemetry"]),
            ai_recommendations=recs,
            compliance_mappings={"NIST_CSF_v2": ["DE.CM-01", "RS.MI-01"]},
            markdown_content=markdown_report,
            created_at=datetime.utcnow(),
            exported_by=approved_by,
        )
        db.add(rep)

        duration = max(1, int((time.perf_counter() - t0) * 1000))
        step.status = "Completed"
        step.duration_ms = duration
        step.token_count = tokens
        step.tools_called = [
            {
                "tool_name": "compile_evidence_report",
                "input_summary": f"events={len(events)}",
                "output_summary": f"Generated {rep.report_id}",
                "duration_ms": duration,
            }
        ]
        step.input_summary = f"Compiled grounded report from {len(events)} stored timeline event(s)"
        step.output_summary = f"Generated {rep.report_id} · Mode: {mode}"
        step.output_data = {
            "mode": mode,
            "error": err,
            "report_id": rep.report_id,
            "markdown_content": markdown_report,
            "executive_summary": exec_summary,
        }
        step.completed_at = datetime.utcnow()
        inc.status = "Resolved"
        inc.current_stage = "Resolved"
        if run:
            run.status = "COMPLETED"
            run.current_stage = "Resolved"
        await db.commit()
        await self._emit(inc.incident_id, "step_complete", {"stage": "Reporting", "agent": "Reporting Agent", "output": step.output_data}, callback)
        await self._emit(inc.incident_id, "pipeline_complete", {"incident_id": inc.incident_id, "status": "Resolved", "report_id": rep.report_id}, callback)


orchestrator = IncidentOrchestrator()

# LangGraph Compiled Graph Export
from langgraph.graph import END, StateGraph
from backend.app.orchestration.state import CyberShieldState


def _graph_detection(state: CyberShieldState) -> Dict[str, Any]:
    return {"threat_findings": {"mode": "graph_route"}, "preliminary_severity": state.get("preliminary_severity", "Medium")}


def _graph_investigation(state: CyberShieldState) -> Dict[str, Any]:
    return {"timeline": state.get("timeline", []), "attack_path_summary": "Correlated"}


def _graph_risk(state: CyberShieldState) -> Dict[str, Any]:
    return {"risk_score": state.get("risk_score", 0.0), "requires_approval": True}


def _graph_route_approval(state: CyberShieldState) -> str:
    return "response_agent" if state.get("approval_granted") is True else "human_gatekeeper"


def _graph_gatekeeper(state: CyberShieldState) -> Dict[str, Any]:
    return {"workflow_status": "AWAITING_APPROVAL", "requires_approval": True}


def _graph_response(state: CyberShieldState) -> Dict[str, Any]:
    return {"proposed_actions": state.get("proposed_actions", [])}


def _graph_recovery(state: CyberShieldState) -> Dict[str, Any]:
    return {"recovery_checklist": state.get("recovery_checklist", [])}


def _graph_reporting(state: CyberShieldState) -> Dict[str, Any]:
    return {"workflow_status": "COMPLETED"}


_wf = StateGraph(CyberShieldState)
_wf.add_node("threat_detection_agent", _graph_detection)
_wf.add_node("investigation_agent", _graph_investigation)
_wf.add_node("risk_assessment_agent", _graph_risk)
_wf.add_node("human_gatekeeper", _graph_gatekeeper)
_wf.add_node("response_agent", _graph_response)
_wf.add_node("recovery_agent", _graph_recovery)
_wf.add_node("reporting_agent", _graph_reporting)

_wf.set_entry_point("threat_detection_agent")
_wf.add_edge("threat_detection_agent", "investigation_agent")
_wf.add_edge("investigation_agent", "risk_assessment_agent")
_wf.add_conditional_edges(
    "risk_assessment_agent",
    _graph_route_approval,
    {"response_agent": "response_agent", "human_gatekeeper": "human_gatekeeper"},
)
_wf.add_edge("response_agent", "recovery_agent")
_wf.add_edge("recovery_agent", "reporting_agent")
_wf.add_edge("reporting_agent", END)

cybershield_graph = _wf.compile()
