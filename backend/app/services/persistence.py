"""
ThreatHunterX Persistence Service.

High-level service that wraps IngestionService to provide
a single entry point for file ingestion and persistence reporting.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from pathlib import Path
from typing import Any

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy.orm import Session

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.core.logging import logger
from app.db.repositories.event import EventRepository
from app.db.repositories.job import IngestionJobRepository
from app.models.ingestion_job import IngestionJob
from app.services.ingestion import IngestionService


class PersistenceService:
    """
    High-level coordinator for log file ingestion and persistence.

    Wraps IngestionService with progress logging and summary reporting.
    Intended to be the primary entry point for all file-based ingestion
    operations in ThreatHunterX.

    Usage
    -----
    ::

        session = SessionLocal()
        service = PersistenceService(session)
        summary = service.run_full_ingest(
            file_path=Path("sample_logs/sysmon/EID1_ProcessCreation.evtx"),
            platform="windows",
            source_name="Sysmon",
        )
        print(summary)
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize with a database session.
        """
        self.session = session
        self.ingestion_service = IngestionService(session)
        self.event_repo = EventRepository(session)
        self.job_repo = IngestionJobRepository(session)

    def run_full_ingest(
        self,
        file_path: Path,
        platform: str = "windows",
        source_name: str = "Sysmon",
    ) -> dict[str, Any]:
        """
        Ingest a log file end-to-end and return a summary dict.

        Parameters
        ----------
        file_path : Path
            Path to the log file (EVTX or JSONL/JSON).
        platform : str
            Source platform: 'windows' or 'linux'.
        source_name : str
            Log source label (e.g., 'Sysmon', 'Auditd').

        Returns
        -------
        dict[str, Any]
            Summary with keys: file, status, job_id, events_processed, error.
        """
        logger.info(
            "PersistenceService: ingesting '%s' (platform=%s, source=%s)",
            file_path.name,
            platform,
            source_name,
        )

        summary: dict[str, Any] = {
            "file": str(file_path),
            "platform": platform,
            "source": source_name,
            "status": None,
            "job_id": None,
            "events_processed": 0,
            "error": None,
        }

        try:
            job: IngestionJob = self.ingestion_service.ingest_file(
                file_path=file_path,
                platform=platform,
                source_name=source_name,
            )
            summary["status"] = job.status
            summary["job_id"] = job.id
            summary["events_processed"] = job.events_processed

            logger.info(
                "PersistenceService: completed job %d — %d events persisted.",
                job.id,
                job.events_processed,
            )

        except Exception as exc:
            summary["status"] = "Failed"
            summary["error"] = str(exc)
            logger.error(
                "PersistenceService: ingestion failed for '%s': %s",
                file_path.name,
                exc,
            )

        return summary

    def ingest_batch(
        self,
        targets: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """
        Ingest a batch of log files and return a list of summaries.

        Parameters
        ----------
        targets : list[dict]
            Each dict must have keys: 'file' (Path), 'platform' (str), 'source_name' (str).

        Returns
        -------
        list[dict[str, Any]]
            One summary dict per target file.

        Example
        -------
        ::

            targets = [
                {"file": Path("sysmon/EID1.evtx"), "platform": "windows", "source_name": "Sysmon"},
                {"file": Path("auditd/auth.log"),  "platform": "linux",   "source_name": "Auditd"},
            ]
            summaries = service.ingest_batch(targets)
        """
        summaries = []
        for target in targets:
            summary = self.run_full_ingest(
                file_path=target["file"],
                platform=target["platform"],
                source_name=target["source_name"],
            )
            summaries.append(summary)
        return summaries

    def get_database_stats(self) -> dict[str, int]:
        """
        Return high-level counts from the database for reporting.

        Returns
        -------
        dict[str, int]
            Keys: total_events, total_jobs, completed_jobs, failed_jobs.
        """
        from app.models.ingestion_job import IngestionJob as JobModel

        total_events = self.event_repo.search(limit=0)
        total_jobs = self.session.query(JobModel).count()
        completed_jobs = (
            self.session.query(JobModel)
            .filter(JobModel.status == "Completed")
            .count()
        )
        failed_jobs = (
            self.session.query(JobModel)
            .filter(JobModel.status == "Failed")
            .count()
        )

        # Accurate total event count via SQL
        from sqlalchemy import func
        from app.models.event import Event as EventModel

        event_count = (
            self.session.query(func.count(EventModel.id)).scalar() or 0
        )

        return {
            "total_events": event_count,
            "total_jobs": total_jobs,
            "completed_jobs": completed_jobs,
            "failed_jobs": failed_jobs,
        }
