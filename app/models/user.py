import uuid
from datetime import datetime

from sqlalchemy import Column, String, DateTime

from app.db.base import Base


class User(Base):
    __tablename__ = "users"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    username = Column(String, unique=True, nullable=False)
    email = Column(String, unique=True)
    password_hash = Column(String, nullable=False)
    role = Column(String, default="viewer")  # admin | investigator | viewer
    created_at = Column(DateTime, default=datetime.utcnow)
