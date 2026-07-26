"""
ThreatHunterX Log Source Model.

Represents the origin of collected security logs.
"""

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy import String
from sqlalchemy.orm import Mapped
from sqlalchemy.orm import mapped_column
from sqlalchemy.orm import relationship

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.db.base import Base


class LogSource(Base):
    """
    Represents a log source.

    Examples:
        - Sysmon
        - Auditd
        - Suricata
        - Apache
        - Nginx
    """

    __tablename__ = "log_sources"

    name: Mapped[str] = mapped_column(
        String(100),
        unique=True,
        nullable=False,
    )

    platform: Mapped[str] = mapped_column(
        String(50),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    events = relationship(
        "Event",
        back_populates="source",
        cascade="all, delete-orphan",
    )

    def __repr__(self) -> str:
        return (
            f"<LogSource(name='{self.name}', "
            f"platform='{self.platform}')>"
        )