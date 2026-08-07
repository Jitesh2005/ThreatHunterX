"""
Verification script for end-to-end multi-platform database persistence.
"""

from pathlib import Path
from sqlalchemy import text

from app.db.init_db import init_database
from app.db.session import SessionLocal
from app.models.event import Event
from app.models.source import LogSource
from app.models.ingestion_job import IngestionJob
from app.services.ingestion import IngestionService


def test_database_persistence() -> None:
    print("Initializing database and tables...")
    init_database()

    session = SessionLocal()

    # Clean up existing tables
    print("Cleaning database tables for verification testing...")
    session.execute(text("DELETE FROM events"))
    session.execute(text("DELETE FROM log_sources"))
    session.execute(text("DELETE FROM ingestion_jobs"))
    session.commit()

    service = IngestionService(session)

    # Define targets to ingest (one Windows Sysmon, one Linux Auditd)
    targets = [
        {
            "file": Path("../sample_logs/sysmon/EID3_NetworkConnection.evtx"),
            "platform": "windows",
            "source_name": "Sysmon",
        },
        {
            "file": Path("../sample_logs/auditd/EXECVE_ProcessExecution.log"),
            "platform": "linux",
            "source_name": "Auditd",
        },
        {
            "file": Path("../sample_logs/auditd/USER_AUTH_Authentication.log"),
            "platform": "linux",
            "source_name": "Auditd",
        },
    ]

    for target in targets:
        file_path = target["file"]
        print(f"\nIngesting: {file_path}")
        try:
            job = service.ingest_file(
                file_path=file_path,
                platform=target["platform"],
                source_name=target["source_name"],
            )
            print(
                f"  --> Succeeded: Job ID {job.id}, Status: {job.status}, "
                f"Events Processed: {job.events_processed}"
            )
        except Exception as e:
            print(f"  --> Failed to ingest {file_path}: {e}")

    # Query and verify
    print(f"\n{'=' * 60}")
    print("PERSISTED EVENTS VERIFICATION")
    print(f"{'=' * 60}")

    sources = session.query(LogSource).all()
    print(f"\nRegistered Log Sources: {len(sources)}")
    for src in sources:
        print(f"  - Name: {src.name}, Platform: {src.platform} (ID: {src.id})")

    jobs = session.query(IngestionJob).all()
    print(f"\nIngestion Jobs: {len(jobs)}")
    for job in jobs:
        print(f"  - Job: {job.filename}, Status: {job.status}, Events: {job.events_processed}")

    events = session.query(Event).order_by(Event.timestamp.asc()).all()
    print(f"\nTotal Stored Events: {len(events)}")
    for idx, ev in enumerate(events):
        print(f"\n[{idx + 1}] Event details:")
        print(f"  UID        : {ev.event_uid}")
        print(f"  Source     : {ev.source.name} (Platform: {ev.source.platform})")
        print(f"  Timestamp  : {ev.timestamp}")
        print(f"  Hostname   : {ev.hostname}")
        print(f"  Event Type : {ev.event_type}")
        print(f"  Severity   : {ev.severity}")
        # Print a few fields from normalized json payload
        norm = ev.normalized_log
        print("  Normalized payload sample:")
        for k in ("process_id", "parent_process_id", "image", "command_line", "user", "status"):
            if k in norm and norm[k] is not None:
                print(f"    {k:18}: {norm[k]}")

    session.close()


if __name__ == "__main__":
    test_database_persistence()
