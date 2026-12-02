from datetime import datetime, timezone
from typing import Optional, Dict, Any

SOURCE_RELIABILITY = {
    "NIST": 1.0,
    "CISA": 1.0,
    "Enterprise IR Playbook": 0.98,
    "MITRE": 0.95,
    "OWASP": 0.92,
    "Internal Policy": 0.90,
    "Internal Archive": 0.30,
    "Community Threat Feed": 0.70,
}

def calculate_freshness_score(
    status: str,
    created_at: datetime,
    last_updated_at: datetime,
    effective_from: Optional[datetime] = None,
    effective_to: Optional[datetime] = None,
    source: str = "Internal",
    current_time: Optional[datetime] = None
) -> Dict[str, Any]:
    if not current_time:
        current_time = datetime.utcnow()

    # 1. Hard status check
    is_deprecated = status.lower() in ["deprecated", "archived", "superseded"]
    is_draft = status.lower() in ["draft", "under_review"]
    
    # 2. Expiration check
    is_expired = False
    if effective_to and current_time > effective_to:
        is_expired = True

    is_stale = is_deprecated or is_expired

    if is_deprecated:
        return {
            "freshness_score": 0.15,
            "is_stale": True,
            "status_reason": "Document explicitly marked as DEPRECATED or ARCHIVED."
        }
    
    if is_expired:
        return {
            "freshness_score": 0.25,
            "is_stale": True,
            "status_reason": f"Document validity period expired on {effective_to.strftime('%Y-%m-%d')}."
        }

    # 3. Source reliability factor
    reliability = SOURCE_RELIABILITY.get(source, 0.80)

    # 4. Age degradation (half-life of 365 days for policies/playbooks)
    ref_time = last_updated_at or created_at
    age_days = max(0, (current_time - ref_time).days)
    
    # Exponential decay: e^(-lambda * t), half-life = 365 days
    decay = 0.5 ** (age_days / 365.0)

    # Composite freshness calculation
    raw_score = reliability * decay
    if is_draft:
        raw_score *= 0.7 # Penalize unapproved drafts

    freshness_score = round(max(0.1, min(1.0, raw_score)), 3)

    return {
        "freshness_score": freshness_score,
        "is_stale": is_stale or (freshness_score < 0.4),
        "status_reason": "Document active, valid, and within operational effective range."
    }

