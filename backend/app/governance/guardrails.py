import re
from typing import Dict, Any, Tuple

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
    "api_key": r"(?i)(?:bearer\s+[a-zA-Z0-9_\-\.]{32,}|sk-[a-zA-Z0-9]{32,})",
}

class SecurityGuardrail:
    @staticmethod
    def inspect_untrusted_input(text: str) -> Tuple[bool, str]:
        """
        Detects prompt injection attempts in user input, external SIEM logs, or retrieved RAG content.
        Returns: (is_safe, reason)
        """
        for pattern in PROMPT_INJECTION_PATTERNS:
            if re.search(pattern, text):
                return False, f"Potential Prompt Injection Pattern Detected: '{pattern}'"
        return True, "Input validated safe."

    @staticmethod
    def mask_sensitive_pii(text: str) -> str:
        """
        Masks SSN, credit cards, and leaked API keys from logs and prompt contexts.
        """
        sanitized = text
        for pii_type, pattern in PII_PATTERNS.items():
            sanitized = re.sub(pattern, f"[REDACTED_{pii_type.upper()}]", sanitized)
        return sanitized

    @staticmethod
    def validate_action_target(action_type: str, target: str) -> Tuple[bool, str]:
        """
        Safety validation: Ensures critical containment actions cannot target protected core infrastructure
        without explicit multi-party verification.
        """
        protected_targets = ["127.0.0.1", "localhost", "gw.core.corp.local"]
        if target.lower() in protected_targets:
            return False, f"Target '{target}' is protected core infrastructure; automated isolation denied."
        return True, "Target validation passed."

guardrails = SecurityGuardrail()

