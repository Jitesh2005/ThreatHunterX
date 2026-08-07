"""
ThreatHunterX Ingestion Service.

Coordinates file parsing, canonical normalization, and database persistence.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
import uuid

from sqlalchemy.orm import Session

from app.db.repositories.event import EventRepository
from app.db.repositories.job import IngestionJobRepository
from app.db.repositories.source import LogSourceRepository
from app.models.ingestion_job import IngestionJob
from app.ingestion.pipeline import IngestionPipeline


def parse_timestamp(ts_str: Any) -> datetime:
    """
    Parse a timestamp string or object into a timezone-aware datetime object.
    """
    if not ts_str:
        return datetime.now(timezone.utc)
    if isinstance(ts_str, datetime):
        if ts_str.tzinfo is None:
            return ts_str.replace(tzinfo=timezone.utc)
        return ts_str

    try:
        # Normalize ISO Z suffix to standard offset format
        if isinstance(ts_str, str) and ts_str.endswith("Z"):
            ts_str = ts_str[:-1] + "+00:00"
        return datetime.fromisoformat(ts_str)
    except Exception:
        return datetime.now(timezone.utc)


def get_event_type_name(event_id: Any) -> str:
    """
    Resolve event ID/type to a descriptive string name.
    """
    if not event_id:
        return "Unknown Event"
    if isinstance(event_id, str) and not event_id.isdigit():
        return event_id

    mapping = {
        1: "Process Creation",
        3: "Network Connection",
        7: "Image Loaded",
        13: "Registry Value Set",
        22: "DNS Query",
    }
    try:
        eid = int(event_id)
        return mapping.get(eid, f"Sysmon EID {eid}")
    except (TypeError, ValueError):
        return str(event_id)



class IngestionService:
    """
    Service coordinating the end-to-end ingestion and persistence of security logs.
    """

    def __init__(self, session: Session) -> None:
        """
        Initialize the service with database repositories and an ingestion pipeline.
        """
        self.session = session
        self.pipeline = IngestionPipeline()
        self.event_repo = EventRepository(session)
        self.job_repo = IngestionJobRepository(session)
        self.source_repo = LogSourceRepository(session)

    def ingest_file(
        self,
        file_path: Path,
        platform: str = "windows",
        source_name: str = "Sysmon",
    ) -> IngestionJob:
        """
        Ingest a log file, parse, normalize, and store its events in the database.
        """
        # Create Ingestion Job in DB
        job = self.job_repo.create(filename=file_path.name)
        self.job_repo.update_status(job, "Processing")

        try:
            # Resolve Log Source
            source = self.source_repo.get_or_create(
                name=source_name,
                platform=platform,
                description=f"Collected {source_name} logs on {platform}.",
            )

            # Collect raw parsed logs
            raw_events = self.pipeline.collector.collect(file_path)

            events_processed = 0
            for raw_event in raw_events:
                # Normalize log
                normalized = self.pipeline.normalizer.normalize(raw_event)

                event_uid = str(uuid.uuid4())
                timestamp = parse_timestamp(normalized.get("timestamp"))
                hostname = normalized.get("computer") or "Unknown"
                event_type = get_event_type_name(normalized.get("event_id"))

                # Batch insertion (commit=False) to optimize performance
                self.event_repo.create(
                    event_uid=event_uid,
                    timestamp=timestamp,
                    hostname=hostname,
                    event_type=event_type,
                    raw_log=json.dumps(raw_event),
                    normalized_log=normalized,
                    source_id=source.id,
                    severity="Low",
                    commit=False,
                )
                events_processed += 1

            # Commit all batch events and complete the job
            self.session.commit()
            self.job_repo.update_progress(job, events_processed)
            self.job_repo.complete(job, "Completed")

            return job

        except Exception as e:
            # Rollback database transaction on error and mark job as failed
            self.session.rollback()
            self.job_repo.update_status(job, "Failed")
            raise e
