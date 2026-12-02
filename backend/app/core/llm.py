import os
import json
from typing import Optional, Dict, Any, List
from backend.app.core.config import settings

class MultiProviderLLMService:
    def __init__(self):
        self.provider = (settings.LLM_PROVIDER or "groq").lower()
        self.api_key = settings.LLM_API_KEY or settings.GROQ_API_KEY
        self.model = settings.LLM_MODEL
        
        # Configure sensible default models per provider
        if not self.model:
            if self.provider == "openai":
                self.model = "gpt-4o-mini"
            elif self.provider == "gemini":
                self.model = "gemini-2.0-flash"
            else: # groq
                self.model = settings.GROQ_MODEL or "qwen/qwen3.8-27b"

        self.client = None
        self._init_client()

    def _init_client(self):
        if not self.api_key:
            return

        try:
            if self.provider == "openai":
                from openai import OpenAI
                self.client = OpenAI(api_key=self.api_key)
            elif self.provider == "gemini":
                from google import genai
                self.client = genai.Client(api_key=self.api_key)
            elif self.provider == "groq":
                from groq import Groq
                self.client = Groq(api_key=self.api_key)
        except Exception as e:
            print(f"[LLMService] Failed to initialize client for provider '{self.provider}': {e}")
            self.client = None

    def is_available(self) -> bool:
        return self.client is not None and bool(self.api_key)

    def get_status(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model,
            "is_available": self.is_available(),
            "mode": "live" if self.is_available() else "heuristic"
        }

    def generate(
        self,
        prompt: str,
        system_prompt: str = "You are CyberShield AI, a premier enterprise cybersecurity incident response assistant.",
        max_tokens: int = 800,
        temperature: float = 0.2
    ) -> str:
        if not self.is_available():
            return ""

        try:
            if self.provider == "openai":
                res = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": prompt}
                    ],
                    max_tokens=max_tokens,
                    temperature=temperature
                )
                return res.choices[0].message.content or ""

            elif self.provider == "gemini":
                response = self.client.models.generate_content(
                    model=self.model,
                    contents=f"{system_prompt}\n\nUser: {prompt}"
                )
                return response.text or ""

            elif self.provider == "groq":
                res = self.client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": prompt}
                    ],
                    max_tokens=max_tokens,
                    temperature=temperature
                )
                return res.choices[0].message.content or ""

        except Exception as e:
            print(f"[LLMService] Provider '{self.provider}' call error: {e}")
            return ""

        return ""

    def generate_json(
        self,
        prompt: str,
        system_prompt: str = "You are CyberShield AI. Always respond strictly in valid JSON.",
        max_tokens: int = 1000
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
        except Exception as e:
            print(f"[LLMService] JSON parse error: {e}")
            return None

llm_service = MultiProviderLLMService()
