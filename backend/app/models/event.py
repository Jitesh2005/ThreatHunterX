"""
ThreatHunterX Event Model.

Represents a normalized security event collected from
Windows, Linux, or Network log sources.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from datetime import datetime

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy import DateTime
from sqlalchemy import ForeignKey
from sqlalchemy import JSON
from sqlalchemy import String
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column
from sqlalchemy.orm import relationship

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.db.base import Base


class Event(Base):
    """
    Represents a normalized security event.
    """

    __tablename__ = "events"

    # ---------------------------------------------------------
    # Event Information
    # ---------------------------------------------------------

    event_uid: Mapped[str] = mapped_column(
        String(150),
        unique=True,
        nullable=False,
        index=True,
    )

    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    hostname: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        index=True,
    )

    event_type: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        index=True,
    )

    severity: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="Low",
    )

    # ---------------------------------------------------------
    # Event Payload
    # ---------------------------------------------------------

    raw_log: Mapped[str] = mapped_column(
        nullable=False,
    )

    normalized_log: Mapped[dict] = mapped_column(
        JSON,
        nullable=False,
    )

    # ---------------------------------------------------------
    # Relationships
    # ---------------------------------------------------------

    source_id: Mapped[int] = mapped_column(
        ForeignKey("log_sources.id"),
        nullable=False,
    )

    source = relationship(
        "LogSource",
        back_populates="events",
    )

    alerts = relationship(
        "Alert",
        back_populates="event",
        cascade="all, delete-orphan",
    )

    # ---------------------------------------------------------
    # Representation
    # ---------------------------------------------------------

    def __repr__(self) -> str:
        return (
            f"<Event(event_uid='{self.event_uid}', "
            f"hostname='{self.hostname}', "
            f"event_type='{self.event_type}')>"
        )