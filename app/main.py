import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.endpoints import alerts, auth, detect, evidence, ml, response, sniffer, threat_intel
from app.db.base import Base
from app.db.session import engine

# Register ORM models so SQLAlchemy creates their tables on startup
import app.models.alert             # noqa: F401
import app.models.chain_of_custody  # noqa: F401
import app.models.evidence          # noqa: F401
import app.models.user              # noqa: F401

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Create database tables
    Base.metadata.create_all(bind=engine)

    # Start live threat intelligence refresh scheduler
    try:
        from app.services.threat_intel import threat_intel_scheduler
        threat_intel_scheduler.start()
        logger.info("[main] Threat intelligence scheduler started")
    except Exception as exc:
        logger.warning(f"[main] Threat intel scheduler failed to start: {exc}")

    yield

    # Graceful shutdown
    try:
        from app.services.threat_intel import threat_intel_scheduler
        threat_intel_scheduler.stop()
    except Exception:
        pass


app = FastAPI(
    title="ForenSight DFIR",
    description="Automated Digital Forensic Incident Response Platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(auth.router)
app.include_router(sniffer.router)
app.include_router(detect.router)
app.include_router(alerts.router)
app.include_router(ml.router)
app.include_router(response.router)
app.include_router(evidence.router)
app.include_router(threat_intel.router)


@app.get("/")
def root():
    return {
        "message": "ForenSight DFIR API",
        "docs": "/docs",
        "status": "running",
    }
