import uuid
from datetime import datetime
from typing import List, Optional, Dict, Any, Union
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.core.llm import llm_service
from backend.app.governance.guardrails import SecurityGuardrail, record_guardrail_event
from backend.app.models.user import User
from backend.app.models.threat_event import SecurityEvent, ThreatAlert
from backend.app.models.incident import Incident
from backend.app.models.audit import AuditLog
from backend.app.schemas.threat import (
    SecurityEventResponse,
    ThreatAlertResponse,
    AnalyzeThreatRequest,
    EventIngestRequest,
    EventIngestResponse
)

router = APIRouter(prefix="/threats", tags=["Threats"])

# Normalization helper
def normalize_event_payload(raw: Dict[str, Any]) -> Dict[str, Any]:
    # Extract event_type
    event_type = (
        raw.get("event_type") or
        raw.get("event_name") or
        raw.get("signature") or
        raw.get("action") or
        raw.get("message") or
        "Unclassified Security Event"
    )
    # Extract source
    source = (
        raw.get("source") or
        raw.get("vendor") or
        raw.get("sensor") or
        raw.get("log_source") or
        "Generic SIEM/EDR Stream"
    )
    # Extract severity
    raw_sev = str(raw.get("severity") or raw.get("level") or "Medium").capitalize()
    if raw_sev not in ["Low", "Medium", "High", "Critical"]:
        raw_sev = "Medium"
        
    # Extract IPs and Asset
    source_ip = raw.get("source_ip") or raw.get("src_ip") or raw.get("src") or raw.get("client_ip")
    dest_ip = raw.get("destination_ip") or raw.get("dest_ip") or raw.get("dst") or raw.get("target_ip")
    asset = raw.get("affected_asset") or raw.get("host") or raw.get("hostname") or raw.get("computer_name") or raw.get("endpoint")
    user = raw.get("user_identity") or raw.get("user") or raw.get("username") or raw.get("account")

    return {
        "source": source,
        "event_type": event_type,
        "severity": raw_sev,
        "source_ip": str(source_ip) if source_ip else None,
        "destination_ip": str(dest_ip) if dest_ip else None,
        "affected_asset": str(asset) if asset else None,
        "user_identity": str(user) if user else None,
        "raw_payload": raw
    }

@router.get("/samples")
async def get_sample_events(current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    """Provides validated sample security events for instant 1-click UI ingestion testing."""
    return [
        {
            "label": "Ransomware Volume Shadow Copy Deletion (Defender)",
            "source": "Microsoft Defender",
            "event_type": "Volume Shadow Copies Deletion Attempt (vssadmin)",
            "severity": "Critical",
            "source_ip": "10.0.0.12",
            "destination_ip": "10.0.0.12",
            "affected_asset": "SRV-DC-01.corp.local",
            "user_identity": "SYSTEM",
            "raw_payload": {
                "process_name": "vssadmin.exe",
                "command_line": "vssadmin.exe delete shadows /all /quiet",
                "parent_process": "powershell.exe",
                "threat_name": "Ransom:Win32/LockBit.gen!B",
                "target_drive": "C:\\"
            }
        },
        {
            "label": "Mimikatz LSASS Credential Dump (CrowdStrike EDR)",
            "source": "CrowdStrike EDR",
            "event_type": "LSASS Memory Dump & Credential Injection",
            "severity": "Critical",
            "source_ip": "10.0.4.15",
            "destination_ip": "10.0.0.5",
            "affected_asset": "WKSTN-FIN-042.corp.local",
            "user_identity": "jdoe_admin",
            "raw_payload": {
                "process_name": "mimikatz.exe",
                "target_process": "lsass.exe",
                "sha256": "8f4e2c8a7b1d9e6f3a2c5b8e9d1a4f7c2b5e8a1d4f7c2b5e8a1d4f7c2b5e8a1d",
                "tactic": "Credential Access",
                "technique": "T1003.001"
            }
        },
        {
            "label": "Cobalt Strike C2 Beaconing (Palo Alto NGFW)",
            "source": "Palo Alto NGFW",
            "event_type": "Command & Control HTTPS Beaconing",
            "severity": "High",
            "source_ip": "10.0.4.15",
            "destination_ip": "198.51.100.42",
            "affected_asset": "WKSTN-FIN-042.corp.local",
            "user_identity": "jdoe_admin",
            "raw_payload": {
                "protocol": "HTTPS",
                "port": 443,
                "ja3_fingerprint": "72a589da586844d7f0818ce684948eea",
                "jitter_variance": "8%",
                "bytes_out": 512800
            }
        },
        {
            "label": "AWS CloudTrail Console Login Without MFA",
            "source": "AWS CloudTrail",
            "event_type": "ConsoleLogin Without MFA from Unknown Geo",
            "severity": "Medium",
            "source_ip": "203.0.113.88",
            "destination_ip": "172.31.0.1",
            "affected_asset": "AWS-Prod-Account-8371",
            "user_identity": "dev_ops_contractor",
            "raw_payload": {
                "event_name": "ConsoleLogin",
                "mfa_used": "No",
                "city": "Bucharest",
                "country": "Romania"
            }
        },
        {
            "label": "TCP SYN Perimeter Port Scanning (Snort IDS)",
            "source": "Snort IDS",
            "event_type": "Rapid Sequential Port Scan (Nmap)",
            "severity": "Low",
            "source_ip": "192.0.2.77",
            "destination_ip": "198.51.100.1",
            "affected_asset": "FW-EDGE-01",
            "user_identity": "anonymous",
            "raw_payload": {
                "scanned_ports": "21,22,23,80,443,3389,8080",
                "rate": "1500 packets/sec"
            }
        }
    ]

@router.post("/ingest", response_model=EventIngestResponse)
async def ingest_security_events(
    payload: EventIngestRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    raw_list = payload.events if isinstance(payload.events, list) else [payload.events]
    if not raw_list:
        raise HTTPException(status_code=400, detail="No event payload provided.")

    normalized_saved: List[SecurityEvent] = []
    generated_alerts: List[ThreatAlert] = []
    escalated_inc_id = None
    ai_finding = None

    for raw in raw_list:
        norm = normalize_event_payload(raw)
        raw_text_blob = f"{norm['event_type']} {str(norm['raw_payload'])}"
        is_safe_evt, inj_reason = SecurityGuardrail.inspect_untrusted_input(raw_text_blob)
        if not is_safe_evt:
            await record_guardrail_event(
                db=db,
                check_name="prompt_injection",
                verdict="BLOCK",
                raw_text=raw_text_blob,
                username=current_user.username,
                details={"surface": "threat_ingest", "reason": inj_reason},
            )
            norm["event_type"] = "[SANITIZED BY GUARDRAIL] Suspicious Telemetry Content"
        norm["event_type"] = SecurityGuardrail.mask_sensitive_pii(norm["event_type"])
        evt_id = f"EVT-2026-{uuid.uuid4().hex[:6].upper()}"
        
        event = SecurityEvent(
            event_id=evt_id,
            source=norm["source"],
            event_type=norm["event_type"],
            severity=norm["severity"],
            source_ip=norm["source_ip"],
            destination_ip=norm["destination_ip"],
            affected_asset=norm["affected_asset"],
            user_identity=norm["user_identity"],
            raw_payload=norm["raw_payload"],
            timestamp=datetime.utcnow()
        )
        db.add(event)
        normalized_saved.append(event)

        # Threat Detection Agent Correlation
        if payload.auto_correlate and norm["severity"] in ["High", "Critical"]:
            alert_id = f"ALT-2026-{uuid.uuid4().hex[:4].upper()}"
            technique = "T1003.001" if "lsass" in norm["event_type"].lower() else \
                        "T1490" if "shadow" in norm["event_type"].lower() else \
                        "T1071.001" if "beacon" in norm["event_type"].lower() or "c2" in norm["event_type"].lower() else "T1059"
            
            indicators = []
            if norm["source_ip"]: indicators.append(norm["source_ip"])
            if norm["destination_ip"]: indicators.append(norm["destination_ip"])
            if norm.get("raw_payload", {}).get("sha256"): indicators.append(norm["raw_payload"]["sha256"])

            alert = ThreatAlert(
                alert_id=alert_id,
                event_id=evt_id,
                threat_type=norm["event_type"],
                affected_asset=norm["affected_asset"] or "Unassigned Host",
                indicators=indicators,
                severity=norm["severity"],
                confidence=0.95,
                mitre_technique=technique,
                evidence=[
                    {"source": norm["source"], "detail": f"Correlated telemetry matching technique {technique}"}
                ],
                created_at=datetime.utcnow()
            )
            db.add(alert)
            generated_alerts.append(alert)

            # Auto-escalate Critical events to an Incident
            if norm["severity"] == "Critical" and not escalated_inc_id:
                inc_count_res = await db.execute(select(Incident))
                inc_count = len(inc_count_res.scalars().all()) + 1
                escalated_inc_id = f"INC-2026-{str(inc_count).zfill(3)}"
                
                # Dynamic LLM synthesis recorded via unified acall()
                llm_res = await llm_service.acall(
                    db=db,
                    purpose="threat_ingest",
                    prompt=f"A critical security event was detected: {norm['event_type']} on {norm['affected_asset']}. Summarize the attack chain in 2 concise sentences.",
                    system_prompt="You are CyberShield AI Incident Ingestion Engine.",
                    incident_id=escalated_inc_id,
                    user_id=current_user.id,
                )
                groq_summary = llm_res.get("content", "") if llm_res.get("mode") == "llm" else ""
                
                ai_finding = groq_summary or f"Automated correlation triggered on {norm['event_type']} affecting {norm['affected_asset']}. Immediate host scoping initiated."

                new_incident = Incident(
                    incident_id=escalated_inc_id,
                    title=f"Critical Threat Escalation: {norm['event_type']}",
                    description=f"Automated incident created from ingested telemetry event {evt_id} ({norm['source']}).",
                    status="New",
                    severity="Critical",
                    assigned_analyst=current_user.full_name,
                    risk_score=9.2,
                    risk_explanation="Critical severity telemetry detected directly affecting core system integrity.",
                    affected_assets=[norm["affected_asset"]] if norm["affected_asset"] else ["Unknown"],
                    indicators=indicators,
                    mitre_attack_tactics=[technique],
                    ai_investigation_summary=ai_finding,
                    timeline=[
                        {"timestamp": datetime.utcnow().isoformat(), "event": f"Event {evt_id} ingested and escalated to {escalated_inc_id}", "agent": "Threat Detection Agent"}
                    ]
                )
                db.add(new_incident)

    # Audit ingestion
    audit = AuditLog(
        event_type="EVENT_INGESTION",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
        action=f"Ingested {len(normalized_saved)} security event(s). Auto-correlate={payload.auto_correlate}",
        resource=escalated_inc_id or "SECURITY_EVENTS",
        status="SUCCESS",
        details={"events_count": len(normalized_saved), "alerts_count": len(generated_alerts)}
    )
    db.add(audit)

    await db.commit()
    for e in normalized_saved:
        await db.refresh(e)
    for a in generated_alerts:
        await db.refresh(a)

    return EventIngestResponse(
        status="SUCCESS",
        ingested_count=len(normalized_saved),
        normalized_events=[SecurityEventResponse.model_validate(e) for e in normalized_saved],
        correlated_alerts=[ThreatAlertResponse.model_validate(a) for a in generated_alerts],
        escalated_incident_id=escalated_inc_id,
        ai_threat_finding=ai_finding
    )

@router.get("", response_model=List[SecurityEventResponse])
async def list_threats(
    severity: Optional[str] = Query(None, description="Filter by severity (Critical, High, Medium, Low)"),
    source: Optional[str] = Query(None, description="Filter by source (EDR, SIEM, Firewall)"),
    search: Optional[str] = Query(None, description="Search term for asset or event type"),
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    query = select(SecurityEvent).order_by(SecurityEvent.timestamp.desc())
    if severity:
        query = query.filter(SecurityEvent.severity == severity)
    if source:
        query = query.filter(SecurityEvent.source.ilike(f"%{source}%"))
    if search:
        query = query.filter(
            (SecurityEvent.affected_asset.ilike(f"%{search}%")) |
            (SecurityEvent.event_type.ilike(f"%{search}%")) |
            (SecurityEvent.event_id.ilike(f"%{search}%"))
        )
    query = query.offset(offset).limit(limit)
    result = await db.execute(query)
    return result.scalars().all()

@router.get("/alerts", response_model=List[ThreatAlertResponse])
async def list_alerts(
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await db.execute(select(ThreatAlert).order_by(ThreatAlert.created_at.desc()).limit(limit))
    return result.scalars().all()

@router.get("/{event_id}", response_model=SecurityEventResponse)
async def get_threat_event(
    event_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await db.execute(select(SecurityEvent).filter(SecurityEvent.event_id == event_id))
    event = result.scalars().first()
    if not event:
        raise HTTPException(status_code=404, detail="Security event not found")
    return event

@router.post("/analyze")
async def analyze_events(
    request: AnalyzeThreatRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await db.execute(select(SecurityEvent).filter(SecurityEvent.event_id.in_(request.event_ids)))
    events = result.scalars().all()
    if not events:
        raise HTTPException(status_code=404, detail="No matching events found for analysis")

    correlated_findings = {
        "analyzed_count": len(events),
        "detected_attack_pattern": "Credential Dumping via LSASS & Active C2 Ingress",
        "primary_mitre_technique": "T1003.001 - OS Credential Dumping",
        "aggregate_severity": "Critical",
        "confidence_score": 0.96,
        "recommendation": "Escalate to Incident Investigation Agent immediately. Initiate endpoint isolation dry-run.",
    }
    return correlated_findings
