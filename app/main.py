"""FastAPI application factory."""

from __future__ import annotations

import logging
import threading
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from sqlalchemy import func, select

from app import __version__
from app.api.deps import limiter
from app.api.routes import alerts, analysis, auth, cases, evidence, ops
from app.core.config import get_settings
from app.core.logging import setup_logging
from app.core.security import MIN_PASSWORD_LENGTH, hash_password
from app.db import User, get_sessionmaker, init_engine

log = logging.getLogger(__name__)


def _bootstrap(stop: threading.Event) -> None:
    s = get_settings()
    Session = get_sessionmaker()
    with Session.begin() as db:
        if not db.scalar(select(func.count()).select_from(User)):
            pw = s.bootstrap_admin_password.get_secret_value() if s.bootstrap_admin_password else ""
            if len(pw) >= MIN_PASSWORD_LENGTH:
                db.add(
                    User(
                        username=s.bootstrap_admin_user,
                        password_hash=hash_password(pw),
                        role="admin",
                    )
                )
                log.info("bootstrap admin created", extra={"username": s.bootstrap_admin_user})
            else:
                log.warning(
                    "No users exist. Set FORENSIGHT_BOOTSTRAP_ADMIN_PASSWORD (min %d chars) to create one.",
                    MIN_PASSWORD_LENGTH,
                )
    if s.demo_mode:
        from app.services.demo import seed_demo

        with Session.begin() as db:
            seed_demo(db, s)
    if not s.intel_offline and s.env != "test":
        from app.services.intel import refresh_feeds

        def loop() -> None:
            while not stop.is_set():
                try:
                    with Session.begin() as db:
                        refresh_feeds(db, s)
                except Exception:  # feed refresh must never crash the API
                    log.exception("threat-intel refresh failed")
                stop.wait(max(s.intel_ttl_hours, 1) * 3600 / 2)

        threading.Thread(target=loop, name="intel-refresh", daemon=True).start()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    s = get_settings()
    setup_logging(s.log_level, s.log_json)
    s.evidence_dir.mkdir(parents=True, exist_ok=True)
    init_engine(s.database_url)
    stop = threading.Event()
    _bootstrap(stop)
    yield
    stop.set()


def create_app() -> FastAPI:
    s = get_settings()
    app = FastAPI(
        title="ForenSight DFIR API",
        version=__version__,
        description="Network forensics and mini-SOC API. Authenticate via /api/v1/auth/token.",
        lifespan=lifespan,
        docs_url="/docs" if s.env != "production" else None,
        redoc_url=None,
    )
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)  # type: ignore[arg-type]
    app.add_middleware(SlowAPIMiddleware)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=s.cors_origin_list,
        allow_methods=["GET", "POST", "PATCH"],
        allow_headers=["Authorization", "Content-Type"],
        allow_credentials=False,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        resp = await call_next(request)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    @app.exception_handler(Exception)
    async def unhandled(request: Request, exc: Exception) -> JSONResponse:
        log.exception("unhandled error", extra={"path": request.url.path})
        return JSONResponse(
            {"detail": "Internal server error"}, status_code=500
        )  # no paths/stack to clients

    for r in (auth, analysis, alerts, cases, evidence, ops):
        app.include_router(r.router, prefix="/api/v1")
    return app


app = create_app()
