"""
ThreatHunterX Alert Repository.

Handles all database operations for Alert models.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from datetime import datetime
from typing import Optional

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy import func
from sqlalchemy.orm import Session

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.models.alert import Alert


class AlertRepository:
    """
    Repository for managing Alert database records.

    Separates database access from detection business logic,
    following the Repository pattern used throughout ThreatHunterX.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize repository with a database session.
        """
        self.session = session

    # ---------------------------------------------------------
    # Read Operations
    # ---------------------------------------------------------

    def get_by_id(self, alert_id: int) -> Optional[Alert]:
        """
        Retrieve an alert by its database primary key.
        """
        return self.session.query(Alert).filter(Alert.id == alert_id).first()

    def get_by_event_id(self, event_id: int) -> list[Alert]:
        """
        Retrieve all alerts linked to a specific event.
        """
        return (
            self.session.query(Alert)
            .filter(Alert.event_id == event_id)
            .order_by(Alert.detected_at.desc())
            .all()
        )

    def list_recent(
        self,
        limit: int = 50,
        offset: int = 0,
        severity: Optional[str] = None,
    ) -> list[Alert]:
        """
        List the most recent alerts with optional severity filter.
        """
        query = self.session.query(Alert)
        if severity:
            query = query.filter(Alert.severity == severity)
        return query.order_by(Alert.detected_at.desc()).limit(limit).offset(offset).all()

    def search(
        self,
        rule_name: Optional[str] = None,
        severity: Optional[str] = None,
        start_time: Optional[datetime] = None,
        end_time: Optional[datetime] = None,
        mitre_technique: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[Alert]:
        """
        Search and filter alerts with pagination support.
        """
        query = self.session.query(Alert)

        if rule_name:
            query = query.filter(Alert.rule_name.ilike(f"%{rule_name}%"))
        if severity:
            query = query.filter(Alert.severity == severity)
        if start_time:
            query = query.filter(Alert.detected_at >= start_time)
        if end_time:
            query = query.filter(Alert.detected_at <= end_time)

        return query.order_by(Alert.detected_at.desc()).limit(limit).offset(offset).all()

    def count_by_severity(self) -> dict[str, int]:
        """
        Return a count of alerts grouped by severity level.

        Returns
        -------
        dict[str, int]
            Example: {'Critical': 2, 'High': 5, 'Medium': 10, 'Low': 3, 'Info': 1}
        """
        rows = (
            self.session.query(Alert.severity, func.count(Alert.id))
            .group_by(Alert.severity)
            .all()
        )
        return {severity: count for severity, count in rows}

    def count_total(self) -> int:
        """
        Return the total number of stored alerts.
        """
        return self.session.query(func.count(Alert.id)).scalar() or 0

    # ---------------------------------------------------------
    # Write Operations
    # ---------------------------------------------------------

    def create(
        self,
        rule_id: str,
        rule_name: str,
        severity: str,
        event_id: int,
        rule_description: Optional[str] = None,
        sigma_level: Optional[str] = None,
        mitre_techniques: Optional[list[str]] = None,
        tags: Optional[list[str]] = None,
        matched_fields: Optional[dict] = None,
        logsource: Optional[dict] = None,
        commit: bool = True,
    ) -> Alert:
        """
        Create and persist a new alert.

        Parameters
        ----------
        rule_id : str
            Sigma rule UUID or identifier.
        rule_name : str
            Human-readable Sigma rule title.
        severity : str
            ThreatHunterX severity level.
        event_id : int
            Primary key of the triggering Event record.
        commit : bool
            If False, skip the commit (caller manages the transaction).
        """
        alert = Alert(
            rule_id=rule_id,
            rule_name=rule_name,
            rule_description=rule_description,
            severity=severity,
            sigma_level=sigma_level,
            mitre_techniques=mitre_techniques or [],
            tags=tags or [],
            matched_fields=matched_fields or {},
            logsource=logsource or {},
            event_id=event_id,
        )
        self.session.add(alert)
        if commit:
            self.session.commit()
        return alert

    def delete(self, alert: Alert) -> None:
        """
        Delete an alert from the database.
        """
        self.session.delete(alert)
        self.session.commit()
