from pathlib import Path

from app.ingestion.pipeline import IngestionPipeline

pipeline = IngestionPipeline()

files = [
    "EID1_ProcessCreation.evtx",
    "EID3_NetworkConnection.evtx",
    "EID7_ImageLoad.evtx",
    "EID13_RegistryModification.evtx",
    "EID22_DNSQuery.evtx",
]

base_path = Path("../sample_logs/sysmon")

for file in files:
    print("\n" + "=" * 80)
    print(f"Testing: {file}")
    print("=" * 80)

    events = pipeline.run(base_path / file)

    print(f"Total Events : {len(events)}")

    first = events[0]

    print(f"Event ID     : {first['event_id']}")
    print(f"Source       : {first['source']}")
    print(f"Provider     : {first['provider']}")
    print(f"Computer     : {first['computer']}")
    print(f"Timestamp    : {first['timestamp']}")

    print("\nAvailable Fields:")

    for key in sorted(first.keys()):
        print(f"  - {key}")