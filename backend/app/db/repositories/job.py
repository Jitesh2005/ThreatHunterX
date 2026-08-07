"""
ThreatHunterX Ingestion Job Repository.

Handles database operations for IngestionJob models.
"""

from datetime import datetime, timezone
from typing import Optional
from sqlalchemy.orm import Session
from app.models.ingestion_job import IngestionJob


class IngestionJobRepository:
    """
    Repository for managing IngestionJob database records.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize repository with a database session.
        """
        self.session = session

    def get_by_id(self, job_id: int) -> Optional[IngestionJob]:
        """
        Retrieve an ingestion job by its unique database ID.
        """
        return self.session.query(IngestionJob).filter(IngestionJob.id == job_id).first()

    def create(self, filename: str) -> IngestionJob:
        """
        Create and persist a new ingestion job.
        """
        job = IngestionJob(
            filename=filename,
            status="Pending",
            events_processed=0,
            started_at=datetime.now(timezone.utc),
        )
        self.session.add(job)
        self.session.commit()
        return job

    def update_status(self, job: IngestionJob, status: str) -> None:
        """
        Update the status of an ingestion job.
        """
        job.status = status
        self.session.commit()

    def update_progress(self, job: IngestionJob, events_processed: int) -> None:
        """
        Update the count of events processed in this job.
        """
        job.events_processed = events_processed
        self.session.commit()

    def complete(self, job: IngestionJob, status: str = "Completed") -> None:
        """
        Mark the job as finished and set its completion timestamp.
        """
        job.status = status
        job.completed_at = datetime.now(timezone.utc)
        self.session.commit()
