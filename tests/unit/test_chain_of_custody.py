import pytest
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from app.db.base import Base
from app.models.chain_of_custody import ChainOfCustody


def test_chain_of_custody_rows_are_append_only():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)

    session = Session()
    entry = ChainOfCustody(
        evidence_id="evidence-1",
        action="COLLECTED",
        performed_by="tester",
        reason="Initial collection",
    )
    session.add(entry)
    session.commit()

    entry.reason = "tampered"
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()

    session.delete(entry)
    with pytest.raises(IntegrityError):
        session.commit()
    session.rollback()
    session.close()
