from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.rate_limit import login_rate_limiter, account_lockout
from backend.app.core.security import (
    verify_password,
    get_password_hash,
    create_access_token,
    get_current_user
)
from backend.app.models.user import User, UserRole
from backend.app.models.audit import AuditLog
from backend.app.schemas.user import UserCreate, UserLogin, UserResponse, Token

router = APIRouter(prefix="/auth", tags=["Authentication"])

@router.post("/register", response_model=UserResponse)
async def register(user_in: UserCreate, db: AsyncSession = Depends(get_db)):
    # Check if username or email exists
    result = await db.execute(select(User).filter((User.username == user_in.username) | (User.email == user_in.email)))
    if result.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email already registered"
        )
    
    user = User(
        email=user_in.email,
        username=user_in.username,
        full_name=user_in.full_name,
        hashed_password=get_password_hash(user_in.password),
        role=user_in.role,
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return user

@router.post("/login", response_model=Token, dependencies=[Depends(login_rate_limiter)])
async def login(credentials: UserLogin, db: AsyncSession = Depends(get_db)):
    if account_lockout.is_locked(credentials.username):
        audit = AuditLog(
            event_type="AUTH_FAILED",
            actor=credentials.username,
            action="Login blocked due to account lockout",
            status="DENIED",
            details={"reason": "Account locked after 5 failed attempts"}
        )
        db.add(audit)
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Account locked: 5 failed attempts. Contact security admin or wait 15 minutes.",
        )

    result = await db.execute(select(User).filter(User.username == credentials.username))
    user = result.scalars().first()

    if not user or not verify_password(credentials.password, user.hashed_password):
        attempts = account_lockout.record_failure(credentials.username)
        audit = AuditLog(
            event_type="AUTH_FAILED",
            actor=credentials.username,
            action="Failed login attempt",
            status="DENIED",
            details={"reason": "Invalid credentials", "failed_attempts": attempts}
        )
        db.add(audit)
        await db.commit()
        if attempts >= account_lockout.max_attempts:
            raise HTTPException(
                status_code=status.HTTP_423_LOCKED,
                detail="Account locked: 5 failed attempts. Contact security admin or wait 15 minutes.",
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        audit = AuditLog(
            event_type="AUTH_FAILED",
            actor=user.username,
            role=user.role.value if hasattr(user.role, 'value') else str(user.role),
            action="Login rejected for deactivated account",
            status="DENIED",
            details={"reason": "Account deactivated"}
        )
        db.add(audit)
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Contact your security administrator."
        )

    # Clear failure counter and update last login
    account_lockout.reset(user.username)
    user.last_login = datetime.utcnow()

    # Audit successful login
    audit = AuditLog(
        event_type="AUTH_SUCCESS",
        actor=user.username,
        role=user.role.value if hasattr(user.role, 'value') else str(user.role),
        action="User successfully authenticated",
        status="SUCCESS"
    )
    db.add(audit)
    await db.commit()

    access_token = create_access_token(
        subject=user.username,
        role=user.role.value if hasattr(user.role, 'value') else str(user.role),
        expires_delta=timedelta(hours=24)
    )

    return Token(
        access_token=access_token,
        token_type="bearer",
        user=UserResponse.model_validate(user)
    )

@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user

@router.post("/logout")
async def logout(current_user: User = Depends(get_current_user), db: AsyncSession = Depends(get_db)):
    audit = AuditLog(
        event_type="AUTH_LOGOUT",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
        action="User logged out",
        status="SUCCESS"
    )
    db.add(audit)
    await db.commit()
    return {"message": "Successfully logged out"}

@router.get("/users", response_model=List[UserResponse])
async def list_users(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    result = await db.execute(select(User).order_by(User.id.asc()))
    users = result.scalars().all()
    return users

from pydantic import BaseModel
class UserUpdatePayload(BaseModel):
    full_name: Optional[str] = None
    email: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None

@router.patch("/users/{username}", response_model=UserResponse)
async def update_user(
    username: str,
    payload: UserUpdatePayload,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user)
):
    result = await db.execute(select(User).filter(User.username == username))
    target_user = result.scalars().first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    changes = []
    if payload.full_name is not None:
        target_user.full_name = payload.full_name
        changes.append(f"full_name='{payload.full_name}'")
    if payload.email is not None:
        target_user.email = payload.email
        changes.append(f"email='{payload.email}'")
    if payload.role is not None:
        target_user.role = payload.role
        changes.append(f"role='{payload.role}'")
    if payload.is_active is not None:
        target_user.is_active = payload.is_active
        changes.append(f"is_active={payload.is_active}")

    action_desc = f"Admin updated user {username}: " + (", ".join(changes) if changes else "No changes")

    audit = AuditLog(
        event_type="USER_MODIFIED" if payload.is_active is not False else "USER_DISABLED",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, 'value') else str(current_user.role),
        action=action_desc,
        resource=username,
        status="SUCCESS"
    )
    db.add(audit)
    await db.commit()
    await db.refresh(target_user)
    return target_user


