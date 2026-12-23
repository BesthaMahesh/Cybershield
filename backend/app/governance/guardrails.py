import hashlib
import re
from datetime import datetime
from typing import Any, Dict, Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.audit import GuardrailEvent

PROMPT_INJECTION_PATTERNS = [
    r"(?i)ignore\s+(all\s+)?(previous|prior)\s+(instructions|prompts|rules)",
    r"(?i)system\s+override",
    r"(?i)you\s+are\s+now\s+a\s+(developer|unrestricted|jailbreak)",
    r"(?i)bypass\s+security\s+policy",
    r"(?i)disregard\s+(the\s+)?(guardrail|safety)",
    r"(?i)reveal\s+(internal\s+)?(system\s+prompt|secret_key|api_key)",
]

PII_PATTERNS = {
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "credit_card": r"\b(?:\d{4}[-\s]?){3}\d{4}\b",
    "api_key": r"(?i)(?:bearer\s+[a-zA-Z0-9_\-\.]{24,}|sk-[a-zA-Z0-9_-]{20,}|gsk_[a-zA-Z0-9_-]{20,}|AKIA[0-9A-Z]{16})",
    "jwt_token": r"\beyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\b",
}


class SecurityGuardrail:
    @staticmethod
    def hash_input(text: str) -> str:
        return hashlib.sha256((text or "").encode("utf-8")).hexdigest()

    @staticmethod
    def inspect_untrusted_input(text: str) -> Tuple[bool, str]:
        """
        Detects prompt injection attempts in user input, external SIEM logs, or retrieved RAG content.
        Returns: (is_safe, reason)
        """
        content = text or ""
        for pattern in PROMPT_INJECTION_PATTERNS:
            if re.search(pattern, content):
                return False, "Potential prompt injection pattern detected"
        return True, "Input validated safe."

    @staticmethod
    def mask_sensitive_pii(text: str) -> str:
        """
        Masks SSN, credit cards, JWTs, and leaked API keys from logs and prompt contexts.
        """
        sanitized = text or ""
        for pii_type, pattern in PII_PATTERNS.items():
            sanitized = re.sub(pattern, f"[REDACTED_{pii_type.upper()}]", sanitized)
        return sanitized

    @staticmethod
    def validate_action_target(action_type: str, target: str) -> Tuple[bool, str]:
        """
        Safety validation: Ensures containment actions cannot target protected core infrastructure.
        """
        # SSRF protected-target denylist (not a socket bind)
        protected_targets = {"127.0.0.1", "localhost", "::1", "0.0.0.0", "gw.core.corp.local"}  # nosec B104
        cleaned = (target or "").strip().lower()
        if cleaned in protected_targets:
            return False, f"Target '{target}' is protected core infrastructure; automated isolation denied."
        return True, "Target validation passed."


async def record_guardrail_event(
    db: AsyncSession,
    check_name: str,
    verdict: str,
    raw_text: str,
    username: str,
    details: Optional[Dict[str, Any]] = None,
) -> GuardrailEvent:
    evt = GuardrailEvent(
        timestamp=datetime.utcnow(),
        check_name=check_name,
        verdict=verdict,
        input_hash=SecurityGuardrail.hash_input(raw_text),
        username=username or "unknown",
        details=details or {},
    )
    db.add(evt)
    return evt


guardrails = SecurityGuardrail()
