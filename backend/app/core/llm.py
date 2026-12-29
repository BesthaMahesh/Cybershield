import asyncio
from datetime import datetime, timezone
import hashlib
import json
import time
import uuid
from typing import Any, Dict, Optional, Type
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.config import settings
from backend.app.core.telemetry import emit_genai_span
from backend.app.governance.guardrails import SecurityGuardrail
from backend.app.models.audit import LLMCall


def _estimate_tokens(text: str) -> int:
    if not text:
        return 0
    return max(1, int(len(text.split()) * 1.35))


def _compute_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    rates = settings.MODEL_PRICING_PER_1K.get(model) or {"input": 0.0002, "output": 0.0006}
    cost = (prompt_tokens / 1000.0) * rates["input"] + (completion_tokens / 1000.0) * rates["output"]
    return round(cost, 8)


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
        if not self.api_key or self.client is None:
            mode_str = "Local mode (no LLM key)"
            is_live = False
        elif self._last_call_ok:
            mode_str = "live"
            is_live = True
        else:
            mode_str = "Degraded - fallback mode"
            is_live = False
        return {
            "provider": self.provider,
            "model": self.model,
            "is_available": is_live,
            "mode": mode_str,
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

    def _prepare_call(
        self, prompt: str, system_prompt: str
    ) -> tuple[str, str, str, str, float]:
        """Mask PII/secrets and build shared telemetry metadata for an LLM call."""
        sanitized_prompt = SecurityGuardrail.mask_sensitive_pii(prompt)
        sanitized_sys = SecurityGuardrail.mask_sensitive_pii(system_prompt)
        prompt_hash = hashlib.sha256(f"{sanitized_sys}\n{sanitized_prompt}".encode("utf-8")).hexdigest()
        request_id = uuid.uuid4().hex
        t0 = time.perf_counter()
        return sanitized_sys, sanitized_prompt, prompt_hash, request_id, t0

    def _finalize(
        self,
        purpose: str,
        prompt_hash: str,
        request_id: str,
        t0: float,
        content: str,
        mode: str,
        status_val: str,
        error_str: Optional[str],
        error_type: Optional[str],
        p_tok: int,
        c_tok: int,
        estimated: bool,
        retry_count: int,
    ) -> Dict[str, Any]:
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        total_tok = int(p_tok) + int(c_tok)
        cost_usd = _compute_cost_usd(self.model, p_tok, c_tok)
        emit_genai_span(
            purpose=purpose,
            provider=self.provider,
            model=self.model,
            input_tokens=p_tok,
            output_tokens=c_tok,
            status=status_val,
            latency_ms=latency_ms,
            request_id=request_id,
            error_type=error_type,
        )
        return {
            "content": content,
            "mode": mode,
            "status": status_val,
            "error": error_str,
            "error_type": error_type,
            "provider": self.provider,
            "model": self.model,
            "purpose": purpose,
            "prompt_tokens": int(p_tok),
            "completion_tokens": int(c_tok),
            "total_tokens": total_tok,
            "estimated": bool(estimated),
            "latency_ms": latency_ms,
            "time_to_first_token_ms": None,
            "cost_usd": cost_usd,
            "retry_count": retry_count,
            "prompt_hash": prompt_hash,
            "request_id": request_id,
        }

    def _preflight_fallback(
        self, purpose: str, prompt_hash: str, request_id: str, t0: float
    ) -> Optional[Dict[str, Any]]:
        if time.time() < self._circuit_open_until:
            return self._finalize(
                purpose,
                prompt_hash,
                request_id,
                t0,
                "",
                "heuristic",
                "fallback",
                self._last_error or "Circuit breaker open",
                "CircuitBreakerOpen",
                0,
                0,
                False,
                0,
            )
        if not self.client or not self.api_key:
            return self._finalize(
                purpose,
                prompt_hash,
                request_id,
                t0,
                "",
                "heuristic",
                "fallback",
                "No LLM API key configured",
                "MissingAPIKey",
                0,
                0,
                False,
                0,
            )
        return None

    def _record_success(
        self,
        raw: Dict[str, Any],
        sanitized_sys: str,
        sanitized_prompt: str,
        purpose: str,
        prompt_hash: str,
        request_id: str,
        t0: float,
        retries_used: int,
    ) -> Dict[str, Any]:
        self._consecutive_failures = 0
        self._last_call_ok = True
        content = raw.get("content", "") or ""
        p_tok = int(raw.get("prompt_tokens") or 0)
        c_tok = int(raw.get("completion_tokens") or 0)
        estimated = bool(raw.get("estimated", False))
        if p_tok <= 0 or c_tok <= 0:
            p_tok = _estimate_tokens(f"{sanitized_sys} {sanitized_prompt}")
            c_tok = _estimate_tokens(content)
            estimated = True
        return self._finalize(
            purpose,
            prompt_hash,
            request_id,
            t0,
            content,
            "llm",
            "ok",
            None,
            None,
            p_tok,
            c_tok,
            estimated,
            retries_used,
        )

    def _record_failure(
        self,
        last_exc: Optional[Exception],
        purpose: str,
        prompt_hash: str,
        request_id: str,
        t0: float,
        retries_used: int,
    ) -> Dict[str, Any]:
        self._consecutive_failures += 1
        self._last_call_ok = False
        self._last_error = str(last_exc)
        self._last_error_at = datetime.now(timezone.utc).isoformat()
        if self._consecutive_failures >= 3:
            self._circuit_open_until = time.time() + 30.0

        status_kind = (
            "timeout"
            if isinstance(last_exc, TimeoutError) or "timeout" in str(last_exc).lower()
            else "error"
        )
        return self._finalize(
            purpose,
            prompt_hash,
            request_id,
            t0,
            "",
            "heuristic",
            status_kind,
            str(last_exc),
            type(last_exc).__name__,
            0,
            0,
            False,
            retries_used,
        )

    def call(
        self,
        purpose: str,
        prompt: str,
        system_prompt: str = "You are CyberShield AI, an enterprise cybersecurity assistant.",
        max_tokens: int = 800,
        temperature: float = 0.2,
    ) -> Dict[str, Any]:
        sanitized_sys, sanitized_prompt, prompt_hash, request_id, t0 = self._prepare_call(
            prompt, system_prompt
        )
        preflight = self._preflight_fallback(purpose, prompt_hash, request_id, t0)
        if preflight is not None:
            return preflight

        last_exc: Optional[Exception] = None
        retries_used = 0
        for attempt in range(self.max_retries + 1):
            try:
                raw = self._invoke_provider(sanitized_sys, sanitized_prompt, max_tokens, temperature)
                return self._record_success(
                    raw, sanitized_sys, sanitized_prompt, purpose, prompt_hash, request_id, t0, retries_used
                )
            except Exception as exc:
                last_exc = exc
                retries_used = attempt + 1
                if attempt < self.max_retries:
                    time.sleep(self.backoff_base * (2 ** attempt))

        return self._record_failure(last_exc, purpose, prompt_hash, request_id, t0, retries_used)

    async def acall(
        self,
        db: Optional[AsyncSession],
        purpose: str,
        prompt: str,
        system_prompt: str = "You are CyberShield AI, an enterprise cybersecurity assistant.",
        max_tokens: int = 800,
        temperature: float = 0.2,
        incident_id: Optional[str] = None,
        agent_step_id: Optional[str] = None,
        user_id: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Execute LLM call off the event loop via asyncio.to_thread with non-blocking backoff."""
        if "call" in self.__dict__:
            res = await asyncio.to_thread(
                self.call,
                purpose=purpose,
                prompt=prompt,
                system_prompt=system_prompt,
                max_tokens=max_tokens,
                temperature=temperature,
            )
        else:
            sanitized_sys, sanitized_prompt, prompt_hash, request_id, t0 = self._prepare_call(
                prompt, system_prompt
            )
            res = self._preflight_fallback(purpose, prompt_hash, request_id, t0)
            if res is None:
                last_exc: Optional[Exception] = None
                retries_used = 0
                for attempt in range(self.max_retries + 1):
                    try:
                        raw = await asyncio.to_thread(
                            self._invoke_provider,
                            sanitized_sys,
                            sanitized_prompt,
                            max_tokens,
                            temperature,
                        )
                        res = self._record_success(
                            raw,
                            sanitized_sys,
                            sanitized_prompt,
                            purpose,
                            prompt_hash,
                            request_id,
                            t0,
                            retries_used,
                        )
                        break
                    except Exception as exc:
                        last_exc = exc
                        retries_used = attempt + 1
                        if attempt < self.max_retries:
                            await asyncio.sleep(self.backoff_base * (2 ** attempt))
                if res is None:
                    res = self._record_failure(
                        last_exc, purpose, prompt_hash, request_id, t0, retries_used
                    )
        if db is not None and isinstance(res, dict):
            row = LLMCall(
                timestamp=datetime.utcnow(),
                provider=res.get("provider", self.provider),
                model=res.get("model", self.model),
                purpose=purpose,
                incident_id=incident_id,
                agent_step_id=agent_step_id,
                user_id=user_id,
                prompt_tokens=int(res.get("prompt_tokens") or 0),
                completion_tokens=int(res.get("completion_tokens") or 0),
                total_tokens=int(res.get("total_tokens") or 0),
                estimated=bool(res.get("estimated", False)),
                latency_ms=float(res.get("latency_ms") or 0.0),
                time_to_first_token_ms=res.get("time_to_first_token_ms"),
                cost_usd=float(res.get("cost_usd") or 0.0),
                status=res.get("status", "ok"),
                error_type=res.get("error_type"),
                retry_count=int(res.get("retry_count") or 0),
                prompt_hash=res.get("prompt_hash") or hashlib.sha256(prompt.encode("utf-8")).hexdigest(),
                request_id=res.get("request_id") or uuid.uuid4().hex,
            )
            db.add(row)
        return res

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
