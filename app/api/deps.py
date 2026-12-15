"""Shared FastAPI dependencies: settings, DB session, authentication, role checks, rate limit."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from slowapi import Limiter
from slowapi.util import get_remote_address
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import decode_token, role_at_least
from app.db import User, get_session

limiter = Limiter(key_func=get_remote_address, default_limits=["300/minute"])
oauth2 = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/token", auto_error=False)

SettingsDep = Depends(get_settings)
DbDep = Depends(get_session)


@dataclass(frozen=True)
class Principal:
    username: str
    role: str


def current_user(token: str | None = Depends(oauth2), db: Session = DbDep) -> Principal:
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED, "Not authenticated", headers={"WWW-Authenticate": "Bearer"}
    )
    if not token:
        raise unauthorized
    payload = decode_token(token)
    if not payload:
        raise unauthorized
    # Re-check the DB so disabled or deleted users lose access before token expiry.
    user = db.scalars(select(User).where(User.username == payload["sub"])).first()
    if not user or not user.is_active:
        raise unauthorized
    return Principal(user.username, user.role)


def require(role: str) -> Callable[..., Principal]:
    def checker(user: Principal = Depends(current_user)) -> Principal:
        if not role_at_least(user.role, role):
            raise HTTPException(status.HTTP_403_FORBIDDEN, f"Requires role '{role}'")
        return user

    return checker


Viewer = Depends(require("viewer"))
Analyst = Depends(require("analyst"))
Admin = Depends(require("admin"))
__all__ = ["Admin", "Analyst", "DbDep", "Principal", "Settings", "SettingsDep", "Viewer", "limiter"]
