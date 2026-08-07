"""
ThreatHunterX Persistence Test Script.

Validates end-to-end log parsing, canonical normalization, and database storage.
"""

from pathlib import Path
from sqlalchemy import text

from app.db.init_db import init_database
from app.db.session import SessionLocal
from app.models.event import Event
from app.models.source import LogSource
from app.models.ingestion_job import IngestionJob
from app.services.ingestion import IngestionService

# 1. Initialize database and create tables if they do not exist
print("Initializing database...")
init_database()

# 2. Get session
session = SessionLocal()

# 3. Clean up existing tables to ensure deterministic test results
print("Cleaning database tables for testing...")
session.execute(text("DELETE FROM events"))
session.execute(text("DELETE FROM log_sources"))
session.execute(text("DELETE FROM ingestion_jobs"))
session.commit()

# 4. Ingest sample logs
base_path = Path("../sample_logs/sysmon")
files = [
    "EID1_ProcessCreation.evtx",
    "EID3_NetworkConnection.evtx",
    "EID7_ImageLoad.evtx",
]

service = IngestionService(session)

for file in files:
    file_path = base_path / file
    print(f"\nIngesting: {file_path.name}")
    try:
        job = service.ingest_file(
            file_path=file_path,
            platform="windows",
            source_name="Sysmon",
        )
        print(f"Ingestion Succeeded: Job ID {job.id}, Status: {job.status}, Events Processed: {job.events_processed}")
    except Exception as e:
        print(f"Ingestion Failed for {file}: {e}")

# 5. Query and verify results
print("\n" + "=" * 80)
print("VERIFICATION RESULTS")
print("=" * 80)

# Verify Log Sources
sources = session.query(LogSource).all()
print(f"\nTotal Log Sources: {len(sources)}")
for src in sources:
    print(f"  - ID: {src.id}, Name: {src.name}, Platform: {src.platform}")

# Verify Ingestion Jobs
jobs = session.query(IngestionJob).all()
print(f"\nTotal Ingestion Jobs: {len(jobs)}")
for job in jobs:
    print(f"  - ID: {job.id}, File: {job.filename}, Status: {job.status}, Processed: {job.events_processed}, Started: {job.started_at}, Completed: {job.completed_at}")

# Verify Events count
total_events = session.query(Event).count()
print(f"\nTotal Stored Events: {total_events}")

# Retrieve sample events of different types to verify column types
print("\nSample Event Telemetry Verification:")

sample_events = (
    session.query(Event)
    .order_by(Event.timestamp.desc())
    .limit(3)
    .all()
)

for event in sample_events:
    print(f"\nEvent ID: {event.id}")
    print(f"  UID        : {event.event_uid} ({type(event.event_uid)})")
    print(f"  Timestamp  : {event.timestamp} ({type(event.timestamp)})")
    print(f"  Hostname   : {event.hostname} ({type(event.hostname)})")
    print(f"  Event Type : {event.event_type} ({type(event.event_type)})")
    print(f"  Severity   : {event.severity} ({type(event.severity)})")
    print(f"  Source ID  : {event.source_id} ({type(event.source_id)})")
    print(f"  Normalized (Sample Keys): {list(event.normalized_log.keys())[:5]} ({type(event.normalized_log)})")
    print(f"  Raw Log String Length  : {len(event.raw_log)} ({type(event.raw_log)})")

session.close()
