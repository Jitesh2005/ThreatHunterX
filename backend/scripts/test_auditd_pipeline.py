"""
Verification script for Auditd Ingestion Pipeline.
"""

from pathlib import Path
from app.ingestion.pipeline import IngestionPipeline

def test_auditd_pipeline() -> None:
    pipeline = IngestionPipeline()
    base_path = Path("../sample_logs/auditd")

    files = [
        "EXECVE_ProcessExecution.log",
        "USER_AUTH_Authentication.log",
        "USER_CMD_PrivilegedCommand.log",
        "CWD_WorkingDirectory.log",
    ]

    for filename in files:
        file_path = base_path / filename
        print(f"\n{'=' * 60}")
        print(f"Testing Auditd file: {filename}")
        print(f"{'=' * 60}")

        try:
            events = pipeline.run(file_path)
            print(f"Total events parsed: {len(events)}")
            for idx, event in enumerate(events):
                print(f"\nEvent #{idx + 1}:")
                for k, v in sorted(event.items()):
                    print(f"  {k:20}: {v}")
        except Exception as e:
            print(f"Failed to ingest {filename}: {e}")

if __name__ == "__main__":
    test_auditd_pipeline()
