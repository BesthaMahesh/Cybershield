import os
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    model_config = SettingsConfigDict(case_sensitive=True, extra="allow")

    PROJECT_NAME: str = "CyberShield"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"
    
    # Environment & Demo Flag
    ENVIRONMENT: str = os.getenv("ENVIRONMENT", "development")
    DEMO_MODE: bool = os.getenv("DEMO_MODE", "true").lower() == "true"
    DEBUG: bool = os.getenv("DEBUG", "false").lower() == "true"
    
    # Security & JWT
    SECRET_KEY: str = os.getenv("SECRET_KEY", "cybershield-enterprise-secret-key-soc-platform-2026")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24  # 24 hours
    
    # Database
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite+aiosqlite:///./cybershield.db")
    
    # Redis
    REDIS_URL: str = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    USE_REDIS_CACHE: bool = os.getenv("USE_REDIS_CACHE", "false").lower() == "true"
    
    # CORS (Strictly limited to the Vite frontend origin in dev)
    CORS_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]
    
    # Vector DB
    CHROMA_PERSIST_DIRECTORY: str = "./data/chroma_db"
    
    # Multi-Provider LLM Integration
    # Supports LLM_PROVIDER = "groq" | "openai" | "gemini"
    LLM_PROVIDER: str = os.getenv("LLM_PROVIDER", "groq").lower()
    LLM_API_KEY: Optional[str] = os.getenv(
        "LLM_API_KEY",
        os.getenv("GROQ_API_KEY", os.getenv("OPENAI_API_KEY", os.getenv("GEMINI_API_KEY", None)))
    )
    LLM_MODEL: Optional[str] = os.getenv("LLM_MODEL", None)
    
    # Backward compatibility aliases
    GROQ_API_KEY: Optional[str] = os.getenv("GROQ_API_KEY", None)
    GROQ_MODEL: str = os.getenv("GROQ_MODEL", "qwen/qwen3.8-27b")
    USE_GROQ_LLM: bool = os.getenv("USE_GROQ_LLM", "true").lower() == "true"
    
    # MCP
    MCP_DRY_RUN_DEFAULT: bool = True

settings = Settings()
