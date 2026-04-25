import uuid
from datetime import datetime

from sqlalchemy import Column, String, DateTime, Text

from app.db.base import Base


class Evidence(Base):
    __tablename__ = "evidence"

    id           = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    alert_id     = Column(String, nullable=True)    # which alert triggered collection
    source_type  = Column(String, nullable=False)   # "packet_log" | "scan_log" | "alert_snapshot"
    file_path    = Column(String, nullable=False)   # relative path inside data/evidence/<uuid>/
    sha256_hash  = Column(String, nullable=False)   # integrity fingerprint
    description  = Column(Text)
    collected_at = Column(DateTime, default=datetime.utcnow)
    collected_by = Column(String, default="system")
