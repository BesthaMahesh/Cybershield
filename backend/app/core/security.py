from datetime import datetime, timedelta, timezone
from typing import List, Optional

import bcrypt
import jwt
from jwt import InvalidTokenError
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from backend.app.core.config import settings
from backend.app.core.database import get_db
from backend.app.core.rate_limit import write_rate_limiter
from backend.app.models.user import User, UserRole

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login", auto_error=False)

_PUBLIC_ENDPOINTS = {
    ("POST", "/api/v1/auth/login"),
    ("GET", "/health"),
}


def verify_password(plain_password: str, hashed_password: str) -> bool:
    try:
        return bcrypt.checkpw(plain_password.encode("utf-8"), hashed_password.encode("utf-8"))
    except Exception:
        return False


def get_password_hash(password: str) -> str:
    salt = bcrypt.gensalt(rounds=12)
    return bcrypt.hashpw(password.encode("utf-8"), salt).decode("utf-8")


def create_access_token(subject: str, role: str, expires_delta: Optional[timedelta] = None) -> str:
    now = datetime.now(timezone.utc)
    if expires_delta:
        expire = now + expires_delta
    else:
        expire = now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode = {
        "sub": subject,
        "role": role,
        "iss": settings.JWT_ISSUER,
        "iat": int(now.timestamp()),
        "exp": int(expire.timestamp()),
    }
    return jwt.encode(to_encode, settings.JWT_SECRET, algorithm="HS256")


def decode_access_token(token: str) -> dict:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not token:
        raise credentials_exception
    try:
        header = jwt.get_unverified_header(token)
        if header.get("alg") != "HS256":
            raise credentials_exception
        payload = jwt.decode(
            token,
            settings.JWT_SECRET,
            algorithms=["HS256"],
            issuer=settings.JWT_ISSUER,
            options={"require": ["exp", "iat", "sub", "iss"]},
        )
        username = payload.get("sub")
        if not username or not isinstance(username, str):
            raise credentials_exception
        return payload
    except InvalidTokenError:
        raise credentials_exception
    except HTTPException:
        raise
    except Exception:
        raise credentials_exception


async def _load_active_user(token: Optional[str], db: AsyncSession) -> User:
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    if not token:
        raise credentials_exception

    payload = decode_access_token(token)
    username: str = payload["sub"]

    result = await db.execute(select(User).filter(User.username == username))
    user = result.scalars().first()
    if user is None:
        raise credentials_exception
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is disabled",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


async def get_current_user(
    token: Optional[str] = Depends(oauth2_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    return await _load_active_user(token, db)


async def verify_global_auth(
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> Optional[User]:
    """Global authentication dependency for all routes except explicit public allowlist."""
    if request.method == "OPTIONS":
        return None
    if (request.method, request.url.path) in _PUBLIC_ENDPOINTS:
        return None

    auth_header = request.headers.get("Authorization", "")
    token = None
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()

    user = await _load_active_user(token, db)
    request.state.current_user = user

    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        await write_rate_limiter(request)

    return user


ALL_SOC_ROLES = (
    UserRole.SOC_ANALYST,
    UserRole.INCIDENT_RESPONDER,
    UserRole.SECURITY_MANAGER,
    UserRole.ADMIN,
    UserRole.CISO,
)


def require_roles(*roles):
    normalized: list[UserRole] = []
    for item in roles:
        if isinstance(item, (list, tuple, set, frozenset)):
            normalized.extend(item)
        else:
            normalized.append(item)
    allowed_set = frozenset(r.value if hasattr(r, "value") else str(r) for r in normalized)

    def role_checker(current_user: User = Depends(get_current_user)):
        user_role_val = current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role)
        if current_user.role not in normalized and user_role_val not in allowed_set and current_user.role != UserRole.ADMIN:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions to access this resource",
            )
        return current_user

    role_checker._rbac_roles = allowed_set
    return role_checker


def _route_has_rbac(dependant) -> bool:
    stack = list(getattr(dependant, "dependencies", []) or [])
    visited = set()
    while stack:
        dep = stack.pop()
        ident = id(dep)
        if ident in visited:
            continue
        visited.add(ident)
        call = getattr(dep, "call", None)
        if call is not None and hasattr(call, "_rbac_roles"):
            return True
        stack.extend(getattr(dep, "dependencies", []) or [])
    return False


def iter_api_routes(routes):
    """Yield APIRoute instances recursively across direct and included/mounted routers."""
    from fastapi.routing import APIRoute

    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "routes") and getattr(route, "routes", None) is not None:
            yield from iter_api_routes(route.routes)
        elif hasattr(route, "router") and hasattr(route.router, "routes"):
            yield from iter_api_routes(route.router.routes)


def verify_rbac_route_coverage(app) -> list[str]:
    """Scan FastAPI routes and return any non-public routes missing explicit require_roles."""
    uncovered: list[str] = []
    for route in iter_api_routes(app.routes):
        if not route.include_in_schema:
            continue
        for method in sorted(route.methods or []):
            if method in {"HEAD", "OPTIONS"}:
                continue
            if (method, route.path) in _PUBLIC_ENDPOINTS:
                continue
            if not _route_has_rbac(route.dependant):
                uncovered.append(f"{method} {route.path}")
    return sorted(set(uncovered))
