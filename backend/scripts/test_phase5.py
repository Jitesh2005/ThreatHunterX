"""
Phase 5 Verification Script.

Tests complete database persistence end-to-end:
  - Database and table initialization (including new alerts table)
  - PersistenceService batch ingestion from all sample log files
  - EventRepository search and filtering
  - IngestionJob creation and completion tracking
  - LogSource registration
  - Database statistics reporting

Run from the backend directory:
    python -m scripts.test_phase5
"""

from pathlib import Path
from sqlalchemy import text

from app.db.init_db import init_database
from app.db.session import SessionLocal
from app.models.alert import Alert
from app.models.event import Event
from app.models.ingestion_job import IngestionJob
from app.models.source import LogSource
from app.services.persistence import PersistenceService


SAMPLE_LOGS = Path("../sample_logs")

TARGETS = [
    {
        "file": SAMPLE_LOGS / "sysmon" / "EID1_ProcessCreation.evtx",
        "platform": "windows",
        "source_name": "Sysmon",
    },
    {
        "file": SAMPLE_LOGS / "sysmon" / "EID3_NetworkConnection.evtx",
        "platform": "windows",
        "source_name": "Sysmon",
    },
    {
        "file": SAMPLE_LOGS / "sysmon" / "EID7_ImageLoad.evtx",
        "platform": "windows",
        "source_name": "Sysmon",
    },
    {
        "file": SAMPLE_LOGS / "sysmon" / "EID13_RegistryModification.evtx",
        "platform": "windows",
        "source_name": "Sysmon",
    },
    {
        "file": SAMPLE_LOGS / "sysmon" / "EID22_DNSQuery.evtx",
        "platform": "windows",
        "source_name": "Sysmon",
    },
    {
        "file": SAMPLE_LOGS / "auditd" / "EXECVE_ProcessExecution.log",
        "platform": "linux",
        "source_name": "Auditd",
    },
    {
        "file": SAMPLE_LOGS / "auditd" / "USER_AUTH_Authentication.log",
        "platform": "linux",
        "source_name": "Auditd",
    },
]


def separator(label: str = "") -> None:
    print(f"\n{'=' * 60}")
    if label:
        print(f"  {label}")
        print(f"{'=' * 60}")


def test_phase5() -> None:
    separator("PHASE 5 - DATABASE PERSISTENCE VERIFICATION")

    # -------------------------------------------------------
    # Step 1: Initialize Database
    # -------------------------------------------------------
    print("\n[1] Initializing database and tables...")
    init_database()
    print("    --> Database initialized (including alerts table).")

    session = SessionLocal()

    # -------------------------------------------------------
    # Step 2: Clean existing data for reproducibility
    # -------------------------------------------------------
    print("\n[2] Cleaning existing test data...")
    session.execute(text("DELETE FROM alerts"))
    session.execute(text("DELETE FROM events"))
    session.execute(text("DELETE FROM log_sources"))
    session.execute(text("DELETE FROM ingestion_jobs"))
    session.commit()
    print("    --> Tables cleared.")

    # -------------------------------------------------------
    # Step 3: Batch ingestion via PersistenceService
    # -------------------------------------------------------
    separator("INGESTION BATCH")
    service = PersistenceService(session)

    available_targets = [t for t in TARGETS if t["file"].exists()]
    missing = [t for t in TARGETS if not t["file"].exists()]

    if missing:
        print(f"\n  WARNING: {len(missing)} sample log file(s) not found:")
        for t in missing:
            print(f"    - {t['file']}")

    print(f"\n  Ingesting {len(available_targets)} log file(s)...\n")

    summaries = service.ingest_batch(available_targets)

    total_events = 0
    for summary in summaries:
        status_icon = "OK" if summary["status"] == "Completed" else "FAIL"
        print(
            f"  [{status_icon}] {Path(summary['file']).name:45s} "
            f"| {summary['events_processed']:>5} events "
            f"| Job #{summary['job_id']} "
            f"| {summary['status']}"
        )
        if summary["error"]:
            print(f"       ERROR: {summary['error']}")
        total_events += summary["events_processed"]

    # -------------------------------------------------------
    # Step 4: Database stats
    # -------------------------------------------------------
    separator("DATABASE STATISTICS")
    stats = service.get_database_stats()
    print(f"\n  Total events stored  : {stats['total_events']}")
    print(f"  Total ingestion jobs : {stats['total_jobs']}")
    print(f"  Completed jobs       : {stats['completed_jobs']}")
    print(f"  Failed jobs          : {stats['failed_jobs']}")

    # -------------------------------------------------------
    # Step 5: Log source summary
    # -------------------------------------------------------
    separator("REGISTERED LOG SOURCES")
    sources = session.query(LogSource).all()
    print(f"\n  Registered sources: {len(sources)}")
    for src in sources:
        event_count = (
            session.query(Event).filter(Event.source_id == src.id).count()
        )
        print(
            f"  - {src.name:15s} | Platform: {src.platform:10s} "
            f"| Events: {event_count}"
        )

    # -------------------------------------------------------
    # Step 6: EventRepository search test
    # -------------------------------------------------------
    separator("EVENT REPOSITORY SEARCH")
    from app.db.repositories.event import EventRepository

    repo = EventRepository(session)

    windows_events = repo.search(limit=5)
    print(f"\n  Most recent 5 events (descending by timestamp):")
    for ev in windows_events:
        print(
            f"  - [{ev.event_type:25s}] host={ev.hostname:25s} "
            f"ts={str(ev.timestamp)[:19]}"
        )

    # -------------------------------------------------------
    # Step 7: Alert table confirmation
    # -------------------------------------------------------
    separator("ALERT TABLE")
    alert_count = session.query(Alert).count()
    print(f"\n  Alerts stored (pre-detection): {alert_count}")
    print("  --> Alert table created and ready for Phase 6 detection engine.")

    # -------------------------------------------------------
    # Result
    # -------------------------------------------------------
    separator("RESULT")

    passed = stats["total_events"] > 0 and stats["completed_jobs"] > 0
    status = "PASSED" if passed else "FAILED"
    print(f"\n  Phase 5 Status: {status}")
    print(f"  Total events persisted: {stats['total_events']}")

    session.close()


if __name__ == "__main__":
    test_phase5()
