"""
Verification script for Multi-Source (Sysmon & Auditd) Ingestion Pipeline.
"""

from pathlib import Path
from app.ingestion.pipeline import IngestionPipeline

def test_multi_source_pipeline() -> None:
    pipeline = IngestionPipeline()

    sysmon_file = Path("../sample_logs/sysmon/EID3_NetworkConnection.evtx")
    auditd_file = Path("../sample_logs/auditd/EXECVE_ProcessExecution.log")

    print(f"\n{'=' * 60}")
    print("Testing Multi-Source Ingestion Pipeline Routing")
    print(f"{'=' * 60}")

    # 1. Test Windows Sysmon EVTX Log
    print(f"\nProcessing Sysmon file: {sysmon_file.name}")
    try:
        sysmon_events = pipeline.run(sysmon_file)
        print(f"  --> SUCCESS: Processed {len(sysmon_events)} Sysmon events.")
        if sysmon_events:
            print(f"  --> Sample Event Source: {sysmon_events[0].get('source')}")
            print(f"  --> Sample Event ID    : {sysmon_events[0].get('event_id')}")
    except Exception as e:
        print(f"  --> FAILED to process Sysmon: {e}")

    # 2. Test Linux Auditd JSON Log
    print(f"\nProcessing Auditd file: {auditd_file.name}")
    try:
        auditd_events = pipeline.run(auditd_file)
        print(f"  --> SUCCESS: Processed {len(auditd_events)} Auditd events.")
        if auditd_events:
            print(f"  --> Sample Event Source: {auditd_events[0].get('source')}")
            print(f"  --> Sample Event Type  : {auditd_events[0].get('event_type')}")
    except Exception as e:
        print(f"  --> FAILED to process Auditd: {e}")

if __name__ == "__main__":
    test_multi_source_pipeline()
