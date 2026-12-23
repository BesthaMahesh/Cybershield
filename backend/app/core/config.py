import json
import os
from typing import Any, List, Optional
from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

_WEAK_SECRETS = {
    "",
    "cybershield-enterprise-secret-key-soc-platform-2026",
    "secret",
    "changeme",
    "default",
    "dev-secret",
    "password",
    "123456",
}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=True, extra="allow")

    PROJECT_NAME: str = "CyberShield"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    # Environment (supports both ENV and ENVIRONMENT)
    ENVIRONMENT: str = os.getenv("ENV") or os.getenv("ENVIRONMENT", "development")
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"

    # Security & JWT (no default fallback; must be set to >= 32 chars in env)
    JWT_SECRET: str = os.getenv("JWT_SECRET") or os.getenv("SECRET_KEY") or ""
    SECRET_KEY: str = ""
    MCP_TOKEN_SECRET: str = os.getenv("MCP_TOKEN_SECRET") or ""
    JWT_ISSUER: str = os.getenv("JWT_ISSUER", "cybershield-soc")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours

    # Database (normalizes Render postgres:// / postgresql:// URLs to asyncpg)
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./cybershield.db")

    @field_validator("DATABASE_URL", mode="before")
    @classmethod
    def normalize_database_url(cls, v: Any) -> str:
        url = str(v or "sqlite+aiosqlite:///./cybershield.db").strip()
        if url.startswith("postgres://"):
            url = "postgresql+asyncpg://" + url[len("postgres://"):]
        elif url.startswith("postgresql://"):
            url = "postgresql+asyncpg://" + url[len("postgresql://"):]
        if url.startswith("postgresql+asyncpg://") and "sslmode=" in url:
            url = url.replace("sslmode=", "ssl=")
        return url

    # Redis
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    USE_REDIS_CACHE: bool = os.getenv("USE_REDIS_CACHE", "false").lower() == "true"

    # CORS (Supports JSON list, comma-separated origins, plus FRONTEND_URL)
    FRONTEND_URL: Optional[str] = os.getenv("FRONTEND_URL", None)
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    @field_validator("CORS_ORIGINS", mode="before")
    @classmethod
    def parse_cors_origins(cls, v: Any) -> List[str]:
        origins: List[str] = []
        if isinstance(v, str):
            raw = v.strip()
            if raw.startswith("["):
                try:
                    parsed = json.loads(raw)
                    if isinstance(parsed, list):
                        origins = [str(o).strip().rstrip("/") for o in parsed if str(o).strip()]
                except json.JSONDecodeError:
                    pass
            if not origins and raw:
                origins = [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]
        elif isinstance(v, list):
            origins = [str(o).strip().rstrip("/") for o in v if str(o).strip()]

        return origins or ["http://localhost:5173", "http://127.0.0.1:5173"]

    def model_post_init(self, __context: Any) -> None:
        jwt_secret = (self.JWT_SECRET or "").strip()
        if not jwt_secret or jwt_secret in _WEAK_SECRETS or len(jwt_secret) < 32:
            raise RuntimeError(
                "FATAL: JWT_SECRET environment variable must be set to a strong random value (>= 32 characters)."
            )
        self.JWT_SECRET = jwt_secret
        self.SECRET_KEY = jwt_secret

        env_val = (os.getenv("ENV") or os.getenv("ENVIRONMENT") or self.ENVIRONMENT or "development").strip().lower()
        self.ENVIRONMENT = env_val
        if self.is_production and self.DEBUG:
            self.DEBUG = False

        if self.FRONTEND_URL:
            cleaned = self.FRONTEND_URL.strip().rstrip("/")
            if cleaned and cleaned not in self.CORS_ORIGINS:
                self.CORS_ORIGINS = [*self.CORS_ORIGINS, cleaned]

    @property
    def is_production(self) -> bool:
        return (self.ENVIRONMENT or "").lower() == "production"

    # Vector DB
    CHROMA_PERSIST_DIRECTORY: str = "./data/chroma_db"

    # Multi-Provider LLM Integration
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "groq").lower()
    LLM_API_KEY: Optional[str] = os.getenv(
        "LLM_API_KEY",
        os.getenv("GROQ_API_KEY", os.getenv("OPENAI_API_KEY", os.getenv("GEMINI_API_KEY", None)))
    )
    LLM_MODEL: Optional[str] = os.getenv("LLM_MODEL", None)

    GROQ_API_KEY: Optional[str] = os.getenv("GROQ_API_KEY", None)
    GROQ_MODEL: str = os.getenv("GROQ_MODEL", "qwen/qwen3.8-27b")
    USE_GROQ_LLM: bool = os.getenv("USE_GROQ_LLM", "true").lower() == "true"

    # LLM Pricing USD per 1K tokens (input, output)
    MODEL_PRICING_PER_1K: dict = {
        "gpt-4o-mini": {"input": 0.00015, "output": 0.0006},
        "gpt-4o": {"input": 0.0025, "output": 0.01},
        "gemini-2.0-flash": {"input": 0.0001, "output": 0.0004},
        "qwen/qwen3.8-27b": {"input": 0.0002, "output": 0.0004},
        "llama-3.3-70b-versatile": {"input": 0.00059, "output": 0.00079},
    }

    # Optional OpenTelemetry / Langfuse exporters
    OTEL_EXPORTER_OTLP_ENDPOINT: Optional[str] = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", None)
    LANGFUSE_PUBLIC_KEY: Optional[str] = os.getenv("LANGFUSE_PUBLIC_KEY", None)
    LANGFUSE_SECRET_KEY: Optional[str] = os.getenv("LANGFUSE_SECRET_KEY", None)
    LANGFUSE_HOST: Optional[str] = os.getenv("LANGFUSE_HOST", None)

    # MCP
    MCP_DRY_RUN_DEFAULT: bool = True


settings = Settings()
