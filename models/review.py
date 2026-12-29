from sqlalchemy import Boolean, Column, String, Text

from database.base import Base


class FindingReview(Base):
    """Analyst decisions about one issue in one scan."""
    __tablename__ = "finding_reviews"
    scan_id = Column(String, primary_key=True)
    issue_id = Column(String, primary_key=True)
    false_positive = Column(Boolean, default=False)
    note = Column(Text, default="")
    remediation = Column(Text, default="")
