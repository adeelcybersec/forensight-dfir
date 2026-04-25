import uuid
from datetime import datetime

from sqlalchemy import Column, String, DateTime, Text, event
from sqlalchemy.exc import IntegrityError

from app.db.base import Base


class ChainOfCustody(Base):
    __tablename__ = "chain_of_custody"

    id          = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    evidence_id = Column(String, nullable=False)   # FK → evidence.id
    action      = Column(String, nullable=False)   # COLLECTED | HASHED | ACCESSED | EXPORTED | INTEGRITY_FAIL
    performed_by = Column(String, default="system") # username or "system"
    reason      = Column(Text)
    detail      = Column(Text)   # extra JSON: hash values, file paths, etc.
    timestamp   = Column(DateTime, default=datetime.utcnow)


# ── Append-only enforcement ────────────────────────────────────────────────────
@event.listens_for(ChainOfCustody, "before_update")
def block_update(mapper, connection, target):
    raise IntegrityError(
        "ChainOfCustody rows are append-only and cannot be modified.",
        params=None, orig=None
    )


@event.listens_for(ChainOfCustody, "before_delete")
def block_delete(mapper, connection, target):
    raise IntegrityError(
        "ChainOfCustody rows are append-only and cannot be deleted.",
        params=None, orig=None
    )
