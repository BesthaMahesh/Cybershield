from datetime import datetime
from typing import Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import ALL_SOC_ROLES, require_roles
from backend.app.models.user import User
from backend.app.models.incident import Incident

router = APIRouter(prefix="/investigations", tags=["Investigations"])

@router.get("/{incident_id}")
async def get_investigation_details(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
) -> Dict[str, Any]:
    result = await db.execute(select(Incident).filter(Incident.incident_id == incident_id))
    incident = result.scalars().first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    return {
        "incident_id": incident.incident_id,
        "title": incident.title,
        "status": incident.status,
        "severity": incident.severity,
        "risk_score": incident.risk_score,
        "risk_explanation": incident.risk_explanation,
        "ai_investigation_summary": incident.ai_investigation_summary,
        "attack_vector": incident.attack_vector,
        "affected_assets": incident.affected_assets,
        "indicators": incident.indicators,
        "mitre_tactics": incident.mitre_attack_tactics,
        "timeline": incident.timeline,
        "correlated_entities": [
            {"type": "Host", "identifier": "WKSTN-FIN-042.corp.local", "role": "Patient Zero / Ingress Host"},
            {"type": "Host", "identifier": "SRV-DC-01.corp.local", "role": "Target Domain Controller"},
            {"type": "User", "identifier": "jdoe_admin", "role": "Compromised Domain Admin Account"},
            {"type": "External IP", "identifier": "198.51.100.42", "role": "C2 Server (Cobalt Strike)"},
        ],
        "attack_graph": {
            "nodes": [
                {"id": "n1", "label": "Phishing Email (Inbound)", "type": "initial_access"},
                {"id": "n2", "label": "WKSTN-FIN-042 (Mimikatz)", "type": "compromised_host"},
                {"id": "n3", "label": "C2 198.51.100.42", "type": "external_c2"},
                {"id": "n4", "label": "SRV-DC-01 (WinRM)", "type": "lateral_movement"},
                {"id": "n5", "label": "Shadow Copies Delete", "type": "impact"},
            ],
            "edges": [
                {"source": "n1", "target": "n2", "label": "Executes payload"},
                {"source": "n2", "target": "n3", "label": "Beaconing HTTPS:443"},
                {"source": "n2", "target": "n4", "label": "Lateral Movement WinRM"},
                {"source": "n4", "target": "n5", "label": "Inhibit recovery"},
            ]
        }
    }

@router.post("/{incident_id}/analyze")
async def trigger_investigation_analysis(
    incident_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES))
):
    result = await db.execute(select(Incident).filter(Incident.incident_id == incident_id))
    incident = result.scalars().first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    # Simulate deep investigation agent correlation
    incident.ai_investigation_summary = (
        "Investigation Agent correlated Windows Security Event 4624 (Logon Type 3 - Network) "
        "originating from WKSTN-FIN-042 to SRV-DC-01 using compromised domain admin hash. "
        "Parent process for lateral beaconing identified as PowerShell with base64 encoded payload."
    )
    await db.commit()
    await db.refresh(incident)
    return {"status": "SUCCESS", "message": "Investigation Agent analysis updated", "incident_id": incident_id}

