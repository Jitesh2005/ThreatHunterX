"""
ThreatHunterX Log Source Repository.

Handles database operations for LogSource models.
"""

from typing import Optional
from sqlalchemy.orm import Session
from app.models.source import LogSource


class LogSourceRepository:
    """
    Repository for managing LogSource database records.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize repository with a database session.
        """
        self.session = session

    def get_by_name(self, name: str) -> Optional[LogSource]:
        """
        Retrieve a log source by its unique name.
        """
        return self.session.query(LogSource).filter(LogSource.name == name).first()

    def create(
        self,
        name: str,
        platform: str,
        description: Optional[str] = None,
    ) -> LogSource:
        """
        Create and persist a new log source record.
        """
        source = LogSource(
            name=name,
            platform=platform,
            description=description,
        )
        self.session.add(source)
        self.session.commit()
        return source

    def get_or_create(
        self,
        name: str,
        platform: str,
        description: Optional[str] = None,
    ) -> LogSource:
        """
        Retrieve a log source by name, or create it if it does not exist.
        """
        source = self.get_by_name(name)
        if not source:
            source = self.create(name, platform, description)
        return source
