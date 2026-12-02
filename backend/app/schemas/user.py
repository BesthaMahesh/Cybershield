from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict
from backend.app.models.user import UserRole

class UserBase(BaseModel):
    email: str = Field(..., description="User corporate email address")
    username: str
    full_name: str
    role: UserRole = UserRole.SOC_ANALYST

class UserCreate(UserBase):
    password: str = Field(..., min_length=4, max_length=128)

class UserLogin(BaseModel):
    username: str = Field(..., min_length=2, max_length=100)
    password: str = Field(..., min_length=4, max_length=128)

class UserResponse(UserBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime] = None

class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserResponse

class TokenPayload(BaseModel):
    sub: Optional[str] = None
    role: Optional[str] = None
    exp: Optional[int] = None
