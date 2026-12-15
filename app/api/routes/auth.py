from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import OAuth2PasswordRequestForm
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import Admin, DbDep, Principal, Viewer, limiter
from app.core.security import (
    MIN_PASSWORD_LENGTH,
    create_access_token,
    hash_password,
    verify_password,
)
from app.db import User

router = APIRouter(prefix="/auth", tags=["auth"])

# Same work factor as a real check, so a wrong username costs as long as a wrong password.
_DUMMY_HASH = hash_password("timing-equaliser-not-a-real-password", iterations=600_000)


class LoginIn(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[A-Za-z0-9_.-]+$")
    password: str = Field(min_length=MIN_PASSWORD_LENGTH, max_length=256)
    role: Literal["viewer", "analyst", "admin"] = "viewer"


def _login(db: Session, username: str, password: str) -> dict:
    user = db.scalars(select(User).where(User.username == username)).first()
    ok = verify_password(password, user.password_hash if user else _DUMMY_HASH)
    if not user or not ok or not user.is_active:
        raise HTTPException(401, "Invalid username or password")
    return {
        "access_token": create_access_token(user.username, user.role),
        "token_type": "bearer",
        "role": user.role,
    }


@router.post("/login")
@limiter.limit("10/minute")
def login(request: Request, body: LoginIn, db: Session = DbDep) -> dict:
    return _login(db, body.username, body.password)


@router.post("/token", include_in_schema=True)
@limiter.limit("10/minute")
def token(
    request: Request, form: OAuth2PasswordRequestForm = Depends(), db: Session = DbDep
) -> dict:
    """OAuth2 form login, used by the Swagger UI 'Authorize' button."""
    return _login(db, form.username, form.password)


@router.get("/me")
def me(user: Principal = Viewer) -> dict:
    return {"username": user.username, "role": user.role}


@router.post("/users", status_code=201)
def create_user(body: UserIn, db: Session = DbDep, admin: Principal = Admin) -> dict:
    if db.scalars(select(User).where(User.username == body.username)).first():
        raise HTTPException(409, "Username already exists")
    db.add(User(username=body.username, password_hash=hash_password(body.password), role=body.role))
    return {"username": body.username, "role": body.role}


@router.get("/users")
def list_users(db: Session = DbDep, admin: Principal = Admin) -> list[dict]:
    return [
        {
            "username": u.username,
            "role": u.role,
            "is_active": u.is_active,
            "created_at": u.created_at.isoformat() + "Z",
        }
        for u in db.scalars(select(User).order_by(User.id))
    ]
