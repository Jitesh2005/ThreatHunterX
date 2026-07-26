"""
ThreatHunterX SQLAlchemy Base.

Provides a common base model with shared fields
for all database tables.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from datetime import datetime, timezone

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy import DateTime
from sqlalchemy.orm import DeclarativeBase
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column


class Base(DeclarativeBase):
    """
    Base class for all ORM models.

    Every table automatically gets:
        - id
        - created_at
        - updated_at
    """

    __abstract__ = True

    id: Mapped[int] = mapped_column(
        primary_key=True,
        index=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
        nullable=False,
    )