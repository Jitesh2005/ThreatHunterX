"""
ThreatHunterX Event Repository.

Handles database operations for Event models.
"""

from datetime import datetime
from typing import Any, List, Optional
from sqlalchemy.orm import Session
from app.models.event import Event


class EventRepository:
    """
    Repository for managing Event database records.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize repository with a database session.
        """
        self.session = session

    def get_by_id(self, event_id: int) -> Optional[Event]:
        """
        Retrieve an event by its unique database ID.
        """
        return self.session.query(Event).filter(Event.id == event_id).first()

    def get_by_uid(self, event_uid: str) -> Optional[Event]:
        """
        Retrieve an event by its unique string UID.
        """
        return self.session.query(Event).filter(Event.event_uid == event_uid).first()

    def create(
        self,
        event_uid: str,
        timestamp: datetime,
        hostname: str,
        event_type: str,
        raw_log: str,
        normalized_log: dict[str, Any],
        source_id: int,
        severity: str = "Low",
        commit: bool = True,
    ) -> Event:
        """
        Create and persist a new normalized event.
        """
        event = Event(
            event_uid=event_uid,
            timestamp=timestamp,
            hostname=hostname,
            event_type=event_type,
            raw_log=raw_log,
            normalized_log=normalized_log,
            source_id=source_id,
            severity=severity,
        )
        self.session.add(event)
        if commit:
            self.session.commit()
        return event

    def delete(self, event: Event) -> None:
        """
        Delete an event from the database.
        """
        self.session.delete(event)
        self.session.commit()

    def search(
        self,
        hostname: Optional[str] = None,
        event_type: Optional[str] = None,
        severity: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        source_id: Optional[int] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> List[Event]:
        """
        Search and filter events with pagination support.
        """
        query = self.session.query(Event)

        if hostname:
            query = query.filter(Event.hostname == hostname)
        if event_type:
            query = query.filter(Event.event_type == event_type)
        if severity:
            query = query.filter(Event.severity == severity)
        if source_id:
            query = query.filter(Event.source_id == source_id)
        if start_time:
            query = query.filter(Event.timestamp >= start_time)
        if end_time:
            query = query.filter(Event.timestamp <= end_time)

        return query.order_by(Event.timestamp.desc()).limit(limit).offset(offset).all()
