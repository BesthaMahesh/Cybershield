from datetime import datetime
import os
import time
from typing import Any, Dict, List, Optional

import psutil
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from backend.app.core.config import settings
from backend.app.core.database import get_db
from backend.app.core.llm import llm_service
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.core.telemetry import get_request_latency_stats
from backend.app.models.audit import AuditLog, LLMCall
from backend.app.models.incident import AgentRun, AgentStep, Incident
from backend.app.models.user import User

router = APIRouter(prefix="/observability", tags=["Observability & Metrics"])

START_TIME = time.time()


@router.get("/health")
async def get_system_health(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES)),
) -> Dict[str, Any]:
    uptime = round(time.time() - START_TIME, 1)

    db_status = "HEALTHY"
    try:
        await db.execute(select(Incident).limit(1))
    except Exception:
        db_status = "DEGRADED"

    running_runs = (
        await db.execute(select(func.count(AgentRun.id)).filter(AgentRun.status == "RUNNING"))
    ).scalar() or 0

    proc = psutil.Process(os.getpid())
    memory_mb = round(proc.memory_info().rss / (1024 * 1024), 2)
    cpu_pct = round(psutil.cpu_percent(interval=None), 2)
    llm_status = llm_service.get_status()

    return {
        "status": "OPERATIONAL" if db_status == "HEALTHY" else "DEGRADED",
        "uptime_seconds": uptime,
        "database": db_status,
        "vector_store": "IN-MEMORY KEYWORD RAG",
        "redis_cache": "ENABLED" if settings.USE_REDIS_CACHE else "DISABLED (In-Memory)",
        "langgraph_orchestrator": f"{running_runs} RUNNING" if running_runs else "IDLE (0 running)",
        "active_agent_runs": int(running_runs),
        "mcp_server": "READY",
        "model_name": llm_status["model"],
        "llm_provider": llm_status["provider"],
        "llm_mode": llm_status["mode"],
        "llm_last_error_at": llm_status.get("last_error_at"),
        "memory_usage_mb": memory_mb,
        "cpu_load_pct": cpu_pct,
    }


@router.get("/traces")
async def get_traces(
    incident_id: Optional[str] = Query(None),
    agent: Optional[str] = Query(None),
    model: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES)),
) -> List[Dict[str, Any]]:
    inc_stmt = select(Incident).order_by(Incident.created_at.desc())
    if incident_id and incident_id != "ALL":
        inc_stmt = inc_stmt.filter(Incident.incident_id == incident_id)
    incidents = (await db.execute(inc_stmt.limit(20))).scalars().all()

    traces: List[Dict[str, Any]] = []
    for inc in incidents:
        steps_stmt = select(AgentStep).filter(AgentStep.incident_id == inc.incident_id).order_by(AgentStep.id.asc())
        if agent:
            steps_stmt = steps_stmt.filter(AgentStep.agent_name.ilike(f"%{agent}%"))
        if status:
            steps_stmt = steps_stmt.filter(AgentStep.status.ilike(f"%{status}%"))
        steps = (await db.execute(steps_stmt)).scalars().all()

        calls_stmt = select(LLMCall).filter(LLMCall.incident_id == inc.incident_id).order_by(LLMCall.id.asc())
        if model:
            calls_stmt = calls_stmt.filter(LLMCall.model.ilike(f"%{model}%"))
        llm_calls = (await db.execute(calls_stmt)).scalars().all()

        if model and not llm_calls:
            continue

        if not steps and not llm_calls:
            continue

        calls_by_step = {c.agent_step_id: c for c in llm_calls if c.agent_step_id}
        spans: List[Dict[str, Any]] = []
        for s in steps:
            c = calls_by_step.get(s.step_id)
            tool_names = [t.get("tool_name") or t.get("tool") for t in (s.tools_called or []) if isinstance(t, dict)]
            spans.append(
                {
                    "span_id": s.step_id,
                    "name": s.agent_name,
                    "agent": s.agent_name,
                    "duration_ms": float(s.duration_ms or 0),
                    "tokens": int(c.total_tokens if c else (s.token_count or 0)),
                    "cost_usd": float(c.cost_usd if c else 0.0),
                    "model": c.model if c else None,
                    "mode": (s.output_data or {}).get("mode") if isinstance(s.output_data, dict) else None,
                    "tool_calls": [tn for tn in tool_names if tn],
                    "status": s.status,
                    "started_at": s.started_at.isoformat() + "Z" if s.started_at else None,
                }
            )

        total_duration = round(sum(sp["duration_ms"] for sp in spans), 2)
        total_tokens = sum(sp["tokens"] for sp in spans)
        traces.append(
            {
                "trace_id": inc.incident_id,
                "incident_id": inc.incident_id,
                "incident_title": inc.title,
                "severity": inc.severity,
                "operation": f"Pipeline Trace: {inc.incident_id}",
                "service": "cybershield-orchestrator",
                "duration_ms": total_duration,
                "total_tokens": total_tokens,
                "status": inc.status,
                "spans": spans,
            }
        )

    return traces


@router.get("/metrics")
async def get_observability_metrics(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES)),
) -> Dict[str, Any]:
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    calls = (await db.execute(select(LLMCall).order_by(LLMCall.timestamp.asc()))).scalars().all()
    today_calls = [c for c in calls if c.timestamp and c.timestamp >= today_start]

    steps_count = (await db.execute(select(func.count(AgentStep.id)))).scalar() or 0
    avg_step_ms = (await db.execute(select(func.avg(AgentStep.duration_ms)))).scalar()
    running_runs = (
        await db.execute(select(func.count(AgentRun.id)).filter(AgentRun.status == "RUNNING"))
    ).scalar() or 0
    mcp_calls_today = (
        await db.execute(
            select(func.count(AuditLog.id)).filter(
                AuditLog.event_type == "MCP_TOOL_EXECUTION",
                AuditLog.timestamp >= today_start,
            )
        )
    ).scalar() or 0

    req_stats = get_request_latency_stats()

    prompt_today = sum(int(c.prompt_tokens or 0) for c in today_calls)
    completion_today = sum(int(c.completion_tokens or 0) for c in today_calls)
    total_today = sum(int(c.total_tokens or 0) for c in today_calls)
    cost_today = round(sum(float(c.cost_usd or 0.0) for c in today_calls), 6)

    error_count = sum(1 for c in calls if c.status in {"error", "timeout"})
    total_retries = sum(int(c.retry_count or 0) for c in calls)
    error_rate = round(error_count / len(calls), 4) if calls else 0.0

    by_model: Dict[str, Dict[str, Any]] = {}
    by_purpose: Dict[str, Dict[str, Any]] = {}
    by_day: Dict[str, Dict[str, Any]] = {}

    for c in calls:
        m = by_model.setdefault(c.model, {"calls": 0, "tokens": 0, "cost_usd": 0.0, "errors": 0, "latency_sum": 0.0})
        m["calls"] += 1
        m["tokens"] += int(c.total_tokens or 0)
        m["cost_usd"] = round(m["cost_usd"] + float(c.cost_usd or 0.0), 6)
        m["latency_sum"] += float(c.latency_ms or 0.0)
        if c.status in {"error", "timeout"}:
            m["errors"] += 1

        p = by_purpose.setdefault(c.purpose, {"calls": 0, "tokens": 0, "cost_usd": 0.0})
        p["calls"] += 1
        p["tokens"] += int(c.total_tokens or 0)
        p["cost_usd"] = round(p["cost_usd"] + float(c.cost_usd or 0.0), 6)

        day_key = c.timestamp.strftime("%Y-%m-%d") if c.timestamp else "unknown"
        d = by_day.setdefault(day_key, {"date": day_key, "tokens": 0, "cost_usd": 0.0, "calls": 0})
        d["calls"] += 1
        d["tokens"] += int(c.total_tokens or 0)
        d["cost_usd"] = round(d["cost_usd"] + float(c.cost_usd or 0.0), 6)

    for mv in by_model.values():
        mv["avg_latency_ms"] = round(mv.pop("latency_sum") / mv["calls"], 2) if mv["calls"] else 0.0

    empty_state = (len(calls) == 0) and (steps_count == 0)

    return {
        "empty_state": empty_state,
        "status": "No data yet" if empty_state else "OK",
        "llm_token_consumption": {
            "prompt_tokens_today": prompt_today,
            "completion_tokens_today": completion_today,
            "total_tokens_today": total_today,
            "estimated_cost_usd": cost_today,
            "total_calls": len(calls),
            "error_rate": error_rate,
            "total_retries": total_retries,
        },
        "latencies_ms": {
            "p50_api_latency": req_stats["p50_ms"],
            "p95_api_latency": req_stats["p95_ms"],
            "p99_api_latency": req_stats["p99_ms"],
            "agent_average_execution": round(float(avg_step_ms), 2) if avg_step_ms is not None else 0.0,
        },
        "throughput": {
            "events_ingested_per_sec": req_stats["throughput_rps"],
            "active_agent_tasks": int(running_runs),
            "mcp_tools_invoked_today": int(mcp_calls_today),
        },
        "by_model": by_model,
        "by_agent": by_purpose,
        "daily_series": list(by_day.values()),
    }
