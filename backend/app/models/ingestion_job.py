"""
ThreatHunterX Ingestion Job Model.

Tracks the ingestion status of log files imported
into ThreatHunterX.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from datetime import datetime
from datetime import timezone

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy import DateTime
from sqlalchemy import Integer
from sqlalchemy import String
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.db.base import Base


class IngestionJob(Base):
    """
    Represents a log ingestion job.
    """

    __tablename__ = "ingestion_jobs"

    filename: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    status: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
        default="Pending",
    )

    events_processed: Mapped[int] = mapped_column(
        Integer,
        default=0,
        nullable=False,
    )

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    completed_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    def __repr__(self) -> str:
        return (
            f"<IngestionJob("
            f"filename='{self.filename}', "
            f"status='{self.status}')>"
        )