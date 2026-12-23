from typing import List, Dict, Any
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.future import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.core.database import get_db
from backend.app.core.security import require_roles, get_password_hash
from backend.app.models.user import User, UserRole
from backend.app.models.audit import AuditLog
from backend.app.schemas.user import AdminUserCreate, UserResponse

router = APIRouter(prefix="/admin", tags=["Admin & RBAC"])

@router.get("/users", response_model=List[UserResponse])
async def list_users(
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_roles([UserRole.ADMIN]))
):
    result = await db.execute(select(User).order_by(User.id))
    return result.scalars().all()

@router.post("/users", response_model=UserResponse)
async def create_user_by_admin(
    user_in: AdminUserCreate,
    db: AsyncSession = Depends(get_db),
    admin_user: User = Depends(require_roles([UserRole.ADMIN]))
):
    result = await db.execute(select(User).filter((User.username == user_in.username) | (User.email == user_in.email)))
    if result.scalars().first():
        raise HTTPException(status_code=400, detail="Username or email already exists")

    new_user = User(
        email=user_in.email,
        username=user_in.username,
        full_name=user_in.full_name,
        hashed_password=get_password_hash(user_in.password),
        role=user_in.role,
        is_active=user_in.is_active,
    )
    db.add(new_user)
    db.add(
        AuditLog(
            event_type="USER_CREATED",
            actor=admin_user.username,
            role=admin_user.role.value if hasattr(admin_user.role, "value") else str(admin_user.role),
            action=f"Admin created user {new_user.username} with role {user_in.role.value}",
            resource=new_user.username,
            status="SUCCESS",
        )
    )
    await db.commit()
    await db.refresh(new_user)
    return new_user

