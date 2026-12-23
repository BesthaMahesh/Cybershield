import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import jwt as pyjwt
import pytest
from fastapi.routing import APIRoute
from httpx import ASGITransport, AsyncClient
from sqlalchemy.future import select

from backend.app.core.config import settings
from backend.app.core.database import AsyncSessionLocal
from backend.app.core.security import create_access_token, get_password_hash
from backend.app.main import app
from backend.app.models.audit import AuditLog
from backend.app.models.user import User, UserRole


def _seed_password() -> str:
    return os.environ["SEED_USER_PASSWORD"]


async def _login(ac: AsyncClient, username: str, password: str | None = None) -> str:
    res = await ac.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password or _seed_password()},
    )
    assert res.status_code == 200, f"Login failed for {username}: {res.status_code} {res.text}"
    return res.json()["access_token"]


def _collect_protected_routes() -> list[tuple[str, str]]:
    public = {("POST", "/api/v1/auth/login"), ("GET", "/health")}
    items: list[tuple[str, str]] = []
    for route in app.routes:
        if not isinstance(route, APIRoute):
            continue
        if not route.include_in_schema:
            continue
        for method in sorted(route.methods or []):
            if method in {"HEAD", "OPTIONS"}:
                continue
            if (method, route.path) in public:
                continue
            path = re.sub(r"\{[^}]+\}", "test-id-1", route.path)
            items.append((method, path))
    return sorted(set(items))


PROTECTED_ROUTES = _collect_protected_routes()


# ---------------------------------------------------------------------------
# Phase 1, Item 1: Anyone can register as admin
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_p1_01_public_register_cannot_create_admin():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        res = await ac.post(
            "/api/v1/auth/register",
            json={
                "username": "attacker_admin",
                "email": "attacker@evil.example",
                "full_name": "Attacker Admin",
                "password": "StrongAttackerPass!2026",
                "role": "ciso_admin",
            },
        )
        assert res.status_code in (401, 403, 422), (
            f"Expected register with role=ciso_admin to be rejected (401/403/422), got {res.status_code}: {res.text}"
        )

    async with AsyncSessionLocal() as db:
        q = await db.execute(select(User).filter(User.username == "attacker_admin"))
        assert q.scalars().first() is None, "Attacker admin user must never be created!"


# ---------------------------------------------------------------------------
# Phase 1, Item 2: Self-promotion & last-admin protection & role-change audit
# ---------------------------------------------------------------------------
@pytest.mark.anyio
async def test_p1_02_soc_analyst_cannot_self_promote():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        analyst_token = await _login(ac, "soc_analyst")
        res = await ac.patch(
            "/api/v1/auth/users/soc_analyst",
            json={"role": "ciso_admin"},
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert res.status_code == 403, f"Self-promotion should return 403, got {res.status_code}: {res.text}"

    async with AsyncSessionLocal() as db:
        q = await db.execute(select(User).filter(User.username == "soc_analyst"))
        user = q.scalars().first()
        assert user is not None
        assert user.role == UserRole.SOC_ANALYST


@pytest.mark.anyio
async def test_p1_02_cannot_demote_or_disable_last_admin_and_audits_role_change():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        admin_token = await _login(ac, "ciso_admin")
        headers = {"Authorization": f"Bearer {admin_token}"}

        # Cannot demote last remaining admin
        res_demote = await ac.patch(
            "/api/v1/auth/users/ciso_admin",
            json={"role": "soc_analyst"},
            headers=headers,
        )
        assert res_demote.status_code in (400, 409), f"Demoting last admin must fail, got {res_demote.status_code}"

        # Cannot disable last remaining admin
        res_disable = await ac.patch(
            "/api/v1/auth/users/ciso_admin",
            json={"is_active": False},
            headers=headers,
        )
        assert res_disable.status_code in (400, 409), f"Disabling last admin must fail, got {res_disable.status_code}"

        # Valid admin role change writes structured audit with actor, target, old role, new role
        res_promote = await ac.patch(
            "/api/v1/auth/users/soc_analyst",
            json={"role": "incident_responder"},
            headers=headers,
        )
        assert res_promote.status_code == 200, res_promote.text

        # Restore back
        res_restore = await ac.patch(
            "/api/v1/auth/users/soc_analyst",
            json={"role": "soc_analyst"},
            headers=headers,
        )
        assert res_restore.status_code == 200

    async with AsyncSessionLocal() as db:
        q = await db.execute(
            select(AuditLog)
            .filter(AuditLog.resource == "soc_analyst", AuditLog.event_type == "ROLE_CHANGED")
            .order_by(AuditLog.id.desc())
        )
        logs = q.scalars().all()
        assert len(logs) >= 1, "Role change must write ROLE_CHANGED audit entry"
        assert "soc_analyst" in (logs[0].action or "")
        assert "incident_responder" in (logs[0].action or "")

    # Normal user can update own profile name without role/is_active
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        analyst_token = await _login(ac, "soc_analyst")
        r_bad = await ac.patch(
            "/api/v1/auth/me",
            json={"full_name": "Sarah", "role": "ciso_admin"},
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert r_bad.status_code == 422, f"Self-profile must reject role field, got {r_bad.status_code}"
        r_ok = await ac.patch(
            "/api/v1/auth/me",
            json={"full_name": "Sarah Connor"},
            headers={"Authorization": f"Bearer {analyst_token}"},
        )
        assert r_ok.status_code == 200


# ---------------------------------------------------------------------------
# Phase 1, Item 3: Global auth, strict JWT, prod docs disabled
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("method,path", PROTECTED_ROUTES)
@pytest.mark.anyio
async def test_p1_03_all_non_public_routes_require_auth(method: str, path: str):
    import asyncio

    async def _probe():
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test", timeout=1.5) as ac:
            async with ac.stream(method, path) as res:
                status_code = res.status_code
                www_auth = res.headers.get("www-authenticate", "")
                return status_code, www_auth

    try:
        status_code, www_auth = await asyncio.wait_for(_probe(), timeout=2.5)
    except asyncio.TimeoutError:
        pytest.fail(f"Unauthenticated {method} {path} streamed/hung instead of returning 401 immediately")

    assert status_code == 401, (
        f"Unauthenticated {method} {path} returned {status_code} instead of 401"
    )
    assert "bearer" in www_auth.lower()


@pytest.mark.anyio
async def test_p1_03_jwt_strict_checks_and_disabled_user():
    secret = os.environ["JWT_SECRET"]
    now = datetime.now(timezone.utc)

    # Expired token
    expired_tok = pyjwt.encode(
        {
            "sub": "soc_analyst",
            "role": "soc_analyst",
            "iss": "cybershield-soc",
            "iat": int((now - timedelta(hours=2)).timestamp()),
            "exp": int((now - timedelta(minutes=5)).timestamp()),
        },
        secret,
        algorithm="HS256",
    )
    # Wrong issuer token
    wrong_iss_tok = pyjwt.encode(
        {
            "sub": "soc_analyst",
            "role": "soc_analyst",
            "iss": "other-issuer",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=30)).timestamp()),
        },
        secret,
        algorithm="HS256",
    )
    # alg=none forged token
    none_tok = pyjwt.encode(
        {
            "sub": "ciso_admin",
            "role": "ciso_admin",
            "iss": "cybershield-soc",
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=30)).timestamp()),
        },
        "",
        algorithm="none",
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        for label, tok in [("expired", expired_tok), ("wrong_iss", wrong_iss_tok), ("alg_none", none_tok)]:
            res = await ac.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok}"})
            assert res.status_code == 401, f"{label} token returned {res.status_code} instead of 401"
            assert "bearer" in res.headers.get("www-authenticate", "").lower()

        # Disabled user token must be rejected even if issued before disablement
        async with AsyncSessionLocal() as db:
            disabled = User(
                username="temp_disabled_check",
                email="temp_disabled@cybershield.io",
                full_name="Temp Disabled",
                hashed_password=get_password_hash("DisabledUserPass!2026"),
                role=UserRole.SOC_ANALYST,
                is_active=True,
            )
            db.add(disabled)
            await db.commit()

        valid_tok = create_access_token("temp_disabled_check", "soc_analyst")

        async with AsyncSessionLocal() as db:
            q = await db.execute(select(User).filter(User.username == "temp_disabled_check"))
            u = q.scalars().first()
            u.is_active = False
            await db.commit()

        res_disabled = await ac.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {valid_tok}"})
        assert res_disabled.status_code in (401, 403), (
            f"Disabled user token must fail, got {res_disabled.status_code}"
        )


def test_p1_03_startup_rejects_missing_or_weak_jwt_secret():
    env_missing = os.environ.copy()
    env_missing.pop("JWT_SECRET", None)
    env_missing.pop("SECRET_KEY", None)
    proc_missing = subprocess.run(
        [sys.executable, "-c", "import backend.app.main"],
        env=env_missing,
        capture_output=True,
        text=True,
    )
    assert proc_missing.returncode != 0, "App started with missing JWT_SECRET!"

    env_default = os.environ.copy()
    env_default["JWT_SECRET"] = "cybershield-enterprise-secret-key-soc-platform-2026"
    proc_default = subprocess.run(
        [sys.executable, "-c", "import backend.app.main"],
        env=env_default,
        capture_output=True,
        text=True,
    )
    assert proc_default.returncode != 0, "App started with default JWT_SECRET!"


def test_p1_03_prod_disables_openapi_docs():
    env_prod = os.environ.copy()
    env_prod["ENV"] = "production"
    env_prod["ENVIRONMENT"] = "production"
    env_prod["JWT_SECRET"] = "prod-strong-random-jwt-secret-key-at-least-32-chars"
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            "from backend.app.main import app; print(app.docs_url, app.redoc_url, app.openapi_url)",
        ],
        env=env_prod,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "None None None", f"Docs enabled in production: {proc.stdout}"
