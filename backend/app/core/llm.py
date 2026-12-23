import json
import time
from typing import Any, Dict, Optional, Type
from pydantic import BaseModel

from backend.app.core.config import settings
from backend.app.governance.guardrails import SecurityGuardrail


class MultiProviderLLMService:
    def __init__(self):
        self.provider = (settings.LLM_PROVIDER or "groq").lower()
        self.api_key = settings.LLM_API_KEY or settings.GROQ_API_KEY
        self.model = settings.LLM_MODEL

        if not self.model:
            if self.provider == "openai":
                self.model = "gpt-4o-mini"
            elif self.provider == "gemini":
                self.model = "gemini-2.0-flash"
            else:
                self.model = settings.GROQ_MODEL or "qwen/qwen3.8-27b"

        self.client = None
        self.timeout_seconds = 15.0
        self.max_retries = 2
        self.backoff_base = 0.25
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._last_call_ok = False
        self._last_error: Optional[str] = None
        self._last_error_at: Optional[str] = None
        self._init_client()

    def _init_client(self):
        if not self.api_key:
            return
        try:
            if self.provider == "openai":
                from openai import OpenAI
                self.client = OpenAI(api_key=self.api_key, timeout=self.timeout_seconds)
            elif self.provider == "gemini":
                from google import genai
                self.client = genai.Client(api_key=self.api_key)
            elif self.provider == "groq":
                from groq import Groq
                self.client = Groq(api_key=self.api_key, timeout=self.timeout_seconds)
        except Exception as e:
            self._last_error = f"Client init failed: {e}"
            self.client = None

    def is_available(self) -> bool:
        if time.time() < self._circuit_open_until:
            return False
        return self.client is not None and bool(self.api_key)

    def get_status(self) -> Dict[str, Any]:
        live_ok = self.is_available() and (self._last_call_ok or self._consecutive_failures == 0)
        return {
            "provider": self.provider,
            "model": self.model,
            "is_available": self.is_available(),
            "mode": "live" if live_ok else "degraded",
            "circuit_open": time.time() < self._circuit_open_until,
            "last_error": self._last_error,
            "last_error_at": self._last_error_at,
        }

    def _invoke_provider(self, system_prompt: str, prompt: str, max_tokens: int, temperature: float) -> Dict[str, Any]:
        if self.provider == "openai":
            res = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt},
                ],
                max_tokens=max_tokens,
                temperature=temperature,
                timeout=self.timeout_seconds,
            )
            usage = getattr(res, "usage", None)
            return {
                "content": res.choices[0].message.content or "",
                "prompt_tokens": int(getattr(usage, "prompt_tokens", 0) or 0),
                "completion_tokens": int(getattr(usage, "completion_tokens", 0) or 0),
                "estimated": usage is None,
            }

        if self.provider == "gemini":
            response = self.client.models.generate_content(
                model=self.model,
                contents=f"{system_prompt}\n\nUser: {prompt}",
            )
            usage = getattr(response, "usage_metadata", None)
            p_tok = int(getattr(usage, "prompt_token_count", 0) or 0)
            c_tok = int(getattr(usage, "candidates_token_count", 0) or 0)
            return {
                "content": response.text or "",
                "prompt_tokens": p_tok,
                "completion_tokens": c_tok,
                "estimated": usage is None,
            }

        if self.provider == "groq":
            res = self.client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": prompt},
                ],
                max_tokens=max_tokens,
                temperature=temperature,
                timeout=self.timeout_seconds,
            )
            usage = getattr(res, "usage", None)
            return {
                "content": res.choices[0].message.content or "",
                "prompt_tokens": int(getattr(usage, "prompt_tokens", 0) or 0),
                "completion_tokens": int(getattr(usage, "completion_tokens", 0) or 0),
                "estimated": usage is None,
            }

        raise RuntimeError(f"Unsupported LLM provider '{self.provider}'")

    def call(
        self,
        purpose: str,
        prompt: str,
        system_prompt: str = "You are CyberShield AI, an enterprise cybersecurity assistant.",
        max_tokens: int = 800,
        temperature: float = 0.2,
    ) -> Dict[str, Any]:
        """
        Unified synchronous LLM call with PII masking, retries with exponential backoff, and circuit breaker.
        Returns metadata dictionary with content, mode ('llm'|'heuristic'), error, token usage, latency_ms.
        """
        sanitized_prompt = SecurityGuardrail.mask_sensitive_pii(prompt)
        sanitized_sys = SecurityGuardrail.mask_sensitive_pii(system_prompt)
        t0 = time.perf_counter()

        if time.time() < self._circuit_open_until:
            return {
                "content": "",
                "mode": "heuristic",
                "status": "fallback",
                "error": self._last_error or "LLM circuit breaker is open",
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                "retry_count": 0,
            }

        if not self.client or not self.api_key:
            return {
                "content": "",
                "mode": "heuristic",
                "status": "fallback",
                "error": "No LLM API key configured",
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                "retry_count": 0,
            }

        last_exc: Optional[Exception] = None
        retries_used = 0
        for attempt in range(self.max_retries + 1):
            try:
                raw = self._invoke_provider(sanitized_sys, sanitized_prompt, max_tokens, temperature)
                self._consecutive_failures = 0
                self._last_call_ok = True
                p_tok = raw["prompt_tokens"]
                c_tok = raw["completion_tokens"]
                return {
                    "content": raw["content"],
                    "mode": "llm",
                    "status": "ok",
                    "error": None,
                    "prompt_tokens": p_tok,
                    "completion_tokens": c_tok,
                    "total_tokens": p_tok + c_tok,
                    "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
                    "retry_count": retries_used,
                    "estimated": raw.get("estimated", False),
                }
            except Exception as exc:
                last_exc = exc
                retries_used = attempt + 1
                if attempt < self.max_retries:
                    time.sleep(self.backoff_base * (2 ** attempt))

        self._consecutive_failures += 1
        self._last_call_ok = False
        self._last_error = str(last_exc)
        from datetime import datetime, timezone
        self._last_error_at = datetime.now(timezone.utc).isoformat()
        if self._consecutive_failures >= 3:
            self._circuit_open_until = time.time() + 30.0

        return {
            "content": "",
            "mode": "heuristic",
            "status": "error",
            "error": str(last_exc),
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "total_tokens": 0,
            "latency_ms": round((time.perf_counter() - t0) * 1000, 2),
            "retry_count": retries_used,
        }

    def generate(
        self,
        prompt: str,
        system_prompt: str = "You are CyberShield AI, a premier enterprise cybersecurity incident response assistant.",
        max_tokens: int = 800,
        temperature: float = 0.2,
    ) -> str:
        res = self.call(purpose="legacy_generate", prompt=prompt, system_prompt=system_prompt, max_tokens=max_tokens, temperature=temperature)
        return res.get("content", "")

    @staticmethod
    def parse_json_model(content: str, model_cls: Type[BaseModel]) -> Optional[BaseModel]:
        if not content:
            return None
        try:
            cleaned = content.strip()
            if cleaned.startswith("```json"):
                cleaned = cleaned[7:]
            if cleaned.startswith("```"):
                cleaned = cleaned[3:]
            if cleaned.endswith("```"):
                cleaned = cleaned[:-3]
            data = json.loads(cleaned.strip())
            return model_cls.model_validate(data)
        except Exception:
            return None

    def generate_json(
        self,
        prompt: str,
        system_prompt: str = "You are CyberShield AI. Always respond strictly in valid JSON.",
        max_tokens: int = 1000,
    ) -> Optional[Dict[str, Any]]:
        text = self.generate(prompt=prompt, system_prompt=system_prompt, max_tokens=max_tokens)
        if not text:
            return None
        try:
            cleaned = text.strip()
            if cleaned.startswith("```json"):
                cleaned = cleaned[7:]
            if cleaned.startswith("```"):
                cleaned = cleaned[3:]
            if cleaned.endswith("```"):
                cleaned = cleaned[:-3]
            return json.loads(cleaned.strip())
        except Exception:
            return None


llm_service = MultiProviderLLMService()
