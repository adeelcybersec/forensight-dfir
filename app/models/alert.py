import uuid
from datetime import datetime

from sqlalchemy import Column, String, Float, DateTime, Text

from app.db.base import Base


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    type = Column(String, nullable=False)
    rule = Column(String)
    severity = Column(String, default="low")
    source = Column(String)      # src IP
    target = Column(String)      # dst IP or port
    # FIX: ml_score was referenced in detection_engine but column did not exist
    ml_score = Column(Float, nullable=True)
    # FIX: extra was storing full dict repr — now Text for proper storage
    extra = Column(Text)
    # FIX: timestamp column was missing entirely — crucial for timeline queries
    created_at = Column(DateTime, default=datetime.utcnow)
