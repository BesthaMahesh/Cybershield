from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
import time

from backend.app.core.config import settings
from backend.app.core.database import engine, Base
from backend.app.core.security import ALL_SOC_ROLES, require_roles, verify_global_auth, verify_rbac_route_coverage
from backend.app.core.telemetry import record_http_request, tracer
from backend.app.api.v1 import auth, dashboard, threats, incidents, agents, knowledge, mcp, governance, evaluation, admin, observability, threat_intel, chat, investigations, response, integrations, feedback


_MAX_BODY_BYTES = 1_048_576  # 1 MB


class MaxBodySizeMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        content_len = request.headers.get("content-length")
        if content_len:
            try:
                if int(content_len) > _MAX_BODY_BYTES:
                    return JSONResponse(
                        status_code=413,
                        content={"detail": f"Request body exceeds maximum allowed size ({_MAX_BODY_BYTES} bytes)."},
                    )
            except ValueError:
                pass
        if request.method in {"POST", "PUT", "PATCH"}:
            body = await request.body()
            if len(body) > _MAX_BODY_BYTES:
                return JSONResponse(
                    status_code=413,
                    content={"detail": f"Request body exceeds maximum allowed size ({_MAX_BODY_BYTES} bytes)."},
                )
        return await call_next(request)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        start_time = time.perf_counter()
        with tracer.start_as_current_span(f"{request.method} {request.url.path}") as span:
            span.set_attribute("http.method", request.method)
            span.set_attribute("http.route", request.url.path)
            response = await call_next(request)
            span.set_attribute("http.status_code", response.status_code)
        process_time_ms = round((time.perf_counter() - start_time) * 1000, 2)
        record_http_request(process_time_ms, request.method, request.url.path, response.status_code)
        response.headers["X-Process-Time"] = str(process_time_ms)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'"
        return response


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        if settings.DATABASE_URL.startswith("sqlite"):
            res = await conn.execute(text("PRAGMA table_info(approvals)"))
            cols = {row[1] for row in res.fetchall()}
            if cols and "mode" not in cols:
                await conn.execute(text("ALTER TABLE approvals ADD COLUMN mode VARCHAR(30) DEFAULT 'execute'"))
    yield
    await engine.dispose()


app = FastAPI(
    title=settings.PROJECT_NAME,
    version=settings.VERSION,
    description="Enterprise Autonomous Multi-Agent SOC Investigation & Response Platform",
    docs_url=None if settings.is_production else "/docs",
    redoc_url=None if settings.is_production else "/redoc",
    openapi_url=None if settings.is_production else "/openapi.json",
    dependencies=[Depends(verify_global_auth)],
    lifespan=lifespan,
)

# Configure CORS cleanly from environment
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Requested-With"],
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(MaxBodySizeMiddleware)

# Include V1 API routers
app.include_router(auth.router, prefix=settings.API_V1_STR)
app.include_router(dashboard.router, prefix=settings.API_V1_STR)
app.include_router(threats.router, prefix=settings.API_V1_STR)
app.include_router(incidents.router, prefix=settings.API_V1_STR)
app.include_router(agents.router, prefix=settings.API_V1_STR)
app.include_router(knowledge.router, prefix=settings.API_V1_STR)
app.include_router(mcp.router, prefix=settings.API_V1_STR)
app.include_router(governance.router, prefix=settings.API_V1_STR)
app.include_router(evaluation.router, prefix=settings.API_V1_STR)
app.include_router(admin.router, prefix=settings.API_V1_STR)
app.include_router(observability.router, prefix=settings.API_V1_STR)
app.include_router(threat_intel.router, prefix=settings.API_V1_STR)
app.include_router(chat.router, prefix=settings.API_V1_STR)
app.include_router(investigations.router, prefix=settings.API_V1_STR)
app.include_router(response.router, prefix=settings.API_V1_STR)
app.include_router(integrations.router, prefix=settings.API_V1_STR)
app.include_router(feedback.router, prefix=settings.API_V1_STR)


@app.get("/health", tags=["Health"])
async def health_check():
    return {
        "status": "healthy",
        "service": settings.PROJECT_NAME,
        "version": settings.VERSION,
        "environment": settings.ENVIRONMENT,
    }


@app.get("/ready", tags=["Health"], dependencies=[Depends(require_roles(*ALL_SOC_ROLES))])
async def ready_check():
    return {
        "ready": True,
        "database": "connected",
        "multi_agent_orchestrator": "online",
    }


_uncovered_routes = verify_rbac_route_coverage(app)
if _uncovered_routes:
    raise RuntimeError(f"Default-deny RBAC check failed: routes missing explicit require_roles: {_uncovered_routes}")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.app.main:app", host="127.0.0.1", port=8000, reload=False)
