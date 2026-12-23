from datetime import datetime, timedelta
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.future import select
from sqlalchemy import func
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.rate_limit import login_rate_limiter, account_lockout
from backend.app.core.security import (
    ALL_SOC_ROLES,
    verify_password,
    get_password_hash,
    create_access_token,
    get_current_user,
    require_roles,
)
from backend.app.models.user import User, UserRole
from backend.app.models.audit import AuditLog
from backend.app.schemas.user import (
    UserCreate,
    AdminUserUpdate,
    SelfProfileUpdate,
    UserLogin,
    UserResponse,
    Token,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post("/register", response_model=UserResponse)
async def register(
    user_in: UserCreate,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_roles([UserRole.ADMIN])),
):
    result = await db.execute(
        select(User).filter((User.username == user_in.username) | (User.email == user_in.email))
    )
    if result.scalars().first():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Username or email already registered",
        )

    # Lowest-privilege unactivated user only; privileged roles require /admin/users
    user = User(
        email=user_in.email,
        username=user_in.username,
        full_name=user_in.full_name,
        hashed_password=get_password_hash(user_in.password),
        role=UserRole.SOC_ANALYST,
        is_active=False,
    )
    db.add(user)
    db.add(
        AuditLog(
            event_type="USER_REGISTERED",
            actor=admin_user.username,
            role=admin_user.role.value if hasattr(admin_user.role, "value") else str(admin_user.role),
            action=f"Registered inactive account {user.username} with role soc_analyst",
            resource=user.username,
            status="SUCCESS",
        )
    )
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
            details={"reason": "Account locked after 5 failed attempts"},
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
            details={"reason": "Invalid credentials", "failed_attempts": attempts},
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
            role=user.role.value if hasattr(user.role, "value") else str(user.role),
            action="Login rejected for deactivated account",
            status="DENIED",
            details={"reason": "Account deactivated"},
        )
        db.add(audit)
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated. Contact your security administrator.",
        )

    account_lockout.reset(user.username)
    user.last_login = datetime.utcnow()

    audit = AuditLog(
        event_type="AUTH_SUCCESS",
        actor=user.username,
        role=user.role.value if hasattr(user.role, "value") else str(user.role),
        action="User successfully authenticated",
        status="SUCCESS",
    )
    db.add(audit)
    await db.commit()

    access_token = create_access_token(
        subject=user.username,
        role=user.role.value if hasattr(user.role, "value") else str(user.role),
        expires_delta=timedelta(hours=24),
    )

    return Token(
        access_token=access_token,
        token_type="bearer",
        user=UserResponse.model_validate(user),
    )


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(require_roles(*ALL_SOC_ROLES))):
    return current_user


@router.patch("/me", response_model=UserResponse)
async def update_own_profile(
    payload: SelfProfileUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles(*ALL_SOC_ROLES)),
):
    """Allow an authenticated user to update only their own display name or password."""
    changes = []
    if payload.full_name is not None:
        current_user.full_name = payload.full_name
        changes.append("full_name updated")

    if payload.new_password is not None:
        if not payload.current_password or not verify_password(payload.current_password, current_user.hashed_password):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password is required and must be valid to change password.",
            )
        current_user.hashed_password = get_password_hash(payload.new_password)
        changes.append("password rotated")

    db.add(
        AuditLog(
            event_type="PROFILE_UPDATED",
            actor=current_user.username,
            role=current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role),
            action=f"User updated own profile: {', '.join(changes) if changes else 'No changes'}",
            resource=current_user.username,
            status="SUCCESS",
        )
    )
    await db.commit()
    await db.refresh(current_user)
    return current_user


@router.post("/logout")
async def logout(current_user: User = Depends(require_roles(*ALL_SOC_ROLES)), db: AsyncSession = Depends(get_db)):
    audit = AuditLog(
        event_type="AUTH_LOGOUT",
        actor=current_user.username,
        role=current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role),
        action="User logged out",
        status="SUCCESS",
    )
    db.add(audit)
    await db.commit()
    return {"message": "Successfully logged out"}


@router.get("/users", response_model=List[UserResponse])
async def list_users(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN])),
):
    result = await db.execute(select(User).order_by(User.id.asc()))
    return result.scalars().all()


@router.patch("/users/{username}", response_model=UserResponse)
async def update_user(
    username: str,
    payload: AdminUserUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_roles([UserRole.ADMIN])),
):
    result = await db.execute(select(User).filter(User.username == username))
    target_user = result.scalars().first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    old_role = target_user.role.value if hasattr(target_user.role, "value") else str(target_user.role)
    demoting_admin = (
        target_user.role == UserRole.ADMIN
        and payload.role is not None
        and payload.role != UserRole.ADMIN
    )
    disabling_admin = (
        target_user.role == UserRole.ADMIN
        and target_user.is_active
        and payload.is_active is False
    )

    if demoting_admin or disabling_admin:
        other_admins_res = await db.execute(
            select(func.count(User.id)).filter(
                User.username != target_user.username,
                User.role == UserRole.ADMIN,
                User.is_active == True,
            )
        )
        if (other_admins_res.scalar() or 0) == 0:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot demote or disable the last active ciso_admin account.",
            )

    changes = []
    if payload.full_name is not None:
        target_user.full_name = payload.full_name
        changes.append(f"full_name='{payload.full_name}'")
    if payload.email is not None:
        target_user.email = payload.email
        changes.append(f"email='{payload.email}'")

    role_changed = False
    new_role_str = old_role
    if payload.role is not None and payload.role != target_user.role:
        new_role_str = payload.role.value if hasattr(payload.role, "value") else str(payload.role)
        target_user.role = payload.role
        changes.append(f"role='{old_role}'->'{new_role_str}'")
        role_changed = True

    if payload.is_active is not None:
        target_user.is_active = payload.is_active
        changes.append(f"is_active={payload.is_active}")

    actor_role = current_user.role.value if hasattr(current_user.role, "value") else str(current_user.role)

    if role_changed:
        db.add(
            AuditLog(
                event_type="ROLE_CHANGED",
                actor=current_user.username,
                role=actor_role,
                action=f"Changed role for {username} from {old_role} to {new_role_str}",
                resource=username,
                status="SUCCESS",
                details={
                    "actor": current_user.username,
                    "target": username,
                    "old_role": old_role,
                    "new_role": new_role_str,
                },
            )
        )
    else:
        action_desc = f"Admin updated user {username}: " + (", ".join(changes) if changes else "No changes")
        db.add(
            AuditLog(
                event_type="USER_DISABLED" if payload.is_active is False else "USER_MODIFIED",
                actor=current_user.username,
                role=actor_role,
                action=action_desc,
                resource=username,
                status="SUCCESS",
            )
        )

    await db.commit()
    await db.refresh(target_user)
    return target_user
