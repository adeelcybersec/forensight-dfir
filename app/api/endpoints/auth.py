from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel

from app.db.session import get_db
from app.models.user import User
from app.core.security import (
    verify_password,
    hash_password,
    create_access_token,
    require_auth,
)

router = APIRouter(prefix="/auth")


class RegisterRequest(BaseModel):
    username: str
    email: str | None = None
    password: str
    role: str = "viewer"


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(req: LoginRequest):
    """
    Authenticate and return a JWT bearer token.
    Uses JSON input so the API starts cleanly even without python-multipart.
    """
    with get_db() as db:
        user = db.query(User).filter(User.username == req.username).first()

    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = create_access_token({"sub": user.username, "role": user.role})
    return {"access_token": token, "token_type": "bearer"}


@router.post("/register")
def register(req: RegisterRequest):
    """Register a new user account."""
    with get_db() as db:
        existing = db.query(User).filter(User.username == req.username).first()
        if existing:
            raise HTTPException(status_code=400, detail="Username already taken")

        user = User(
            username=req.username,
            email=req.email,
            password_hash=hash_password(req.password),
            role=req.role,
        )
        db.add(user)

    return {"status": "created", "username": req.username, "role": req.role}


@router.get("/me")
def me(payload: dict = Depends(require_auth)):
    """Return current authenticated user info."""
    return {"username": payload.get("sub"), "role": payload.get("role")}
