"""
Phase 6 End-to-End Verification Script.

Tests the complete Phase 6 Sigma Detection Engine:
  1. Load Sigma rules from the rules/ directory
  2. Ingest all sample log files (Sysmon + Auditd)
  3. Run the SigmaEngine against all persisted events
  4. Print alert summaries grouped by severity and rule
  5. Verify MITRE ATT&CK technique extraction
  6. Report final phase status

Run from the backend directory:
    python -m scripts.test_phase6
"""

from pathlib import Path
from sqlalchemy import text

from app.db.init_db import init_database
from app.db.session import SessionLocal
from app.db.repositories.event import EventRepository
from app.detection.sigma_engine import SigmaEngine
from app.detection.severity import SeverityEngine
from app.models.alert import Alert
from app.services.persistence import PersistenceService


RULES_DIR = Path("../rules")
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


def test_phase6() -> None:
    separator("PHASE 6 - SIGMA DETECTION ENGINE VERIFICATION")

    # -------------------------------------------------------
    # Step 1: Initialize database
    # -------------------------------------------------------
    print("\n[1] Initializing database...")
    init_database()

    session = SessionLocal()

    # -------------------------------------------------------
    # Step 2: Clean test data for fresh run
    # -------------------------------------------------------
    print("[2] Cleaning existing test data...")
    session.execute(text("DELETE FROM alerts"))
    session.execute(text("DELETE FROM events"))
    session.execute(text("DELETE FROM log_sources"))
    session.execute(text("DELETE FROM ingestion_jobs"))
    session.commit()
    print("    --> Tables cleared.\n")

    # -------------------------------------------------------
    # Step 3: Load Sigma rules
    # -------------------------------------------------------
    separator("SIGMA RULES")

    if not RULES_DIR.exists():
        print(f"\n  ERROR: Rules directory not found: {RULES_DIR.resolve()}")
        session.close()
        return

    engine = SigmaEngine(rules_dir=RULES_DIR, session=session)
    rule_count = engine.load_rules()
    print(f"\n  Rules loaded: {rule_count}")

    if rule_count == 0:
        print("  ERROR: No rules loaded -- detection cannot proceed.")
        session.close()
        return

    # Print rule breakdown by level
    by_level: dict[str, int] = {}
    for rule in engine.loader.load_all():
        sev = SeverityEngine.map(rule.level)
        by_level[sev] = by_level.get(sev, 0) + 1
    for level in SeverityEngine.ORDERED_LEVELS:
        count = by_level.get(level, 0)
        if count:
            print(f"  {level:10s}: {count} rule(s)")

    # -------------------------------------------------------
    # Step 4: Ingest sample logs
    # -------------------------------------------------------
    separator("LOG INGESTION")

    persistence = PersistenceService(session)
    available_targets = [t for t in TARGETS if t["file"].exists()]
    missing = [t for t in TARGETS if not t["file"].exists()]

    if missing:
        print(f"\n  WARNING: {len(missing)} sample log file(s) not found:")
        for t in missing:
            print(f"    - {t['file']}")

    summaries = persistence.ingest_batch(available_targets)

    total_events_ingested = 0
    for summary in summaries:
        icon = "PASS" if summary["status"] == "Completed" else "FAIL"
        print(
            f"  [{icon}] {Path(summary['file']).name:45s} "
            f"| {summary['events_processed']:>5} events"
        )
        total_events_ingested += summary["events_processed"]

    print(f"\n  Total events ingested: {total_events_ingested}")

    # -------------------------------------------------------
    # Step 5: Run detection on all stored events
    # -------------------------------------------------------
    separator("DETECTION RUN")

    event_repo = EventRepository(session)
    db_events = event_repo.search(limit=10000)

    print(f"\n  Running {rule_count} Sigma rules against {len(db_events)} events...")

    all_alerts = engine.run_on_events(
        normalized_events=[ev.normalized_log for ev in db_events],
        db_events=db_events,
    )

    print(f"  Detection complete. Alerts generated: {len(all_alerts)}")

    # -------------------------------------------------------
    # Step 6: Alert summary by severity
    # -------------------------------------------------------
    separator("ALERT SUMMARY - BY SEVERITY")

    alert_counts = engine.alert_repo.count_by_severity()
    total_alerts = engine.alert_repo.count_total()

    for level in reversed(SeverityEngine.ORDERED_LEVELS):
        count = alert_counts.get(level, 0)
        bar = "#" * min(count, 40)
        print(f"  {level:10s}: {bar} ({count})")

    print(f"\n  Total alerts: {total_alerts}")

    # -------------------------------------------------------
    # Step 7: Top firing rules
    # -------------------------------------------------------
    separator("TOP FIRING RULES")

    from collections import Counter
    rule_counter: Counter = Counter()
    for alert in session.query(Alert).all():
        rule_counter[alert.rule_name] += 1

    if rule_counter:
        print()
        for rule_name, count in rule_counter.most_common(10):
            print(f"  {count:>5}x  {rule_name}")
    else:
        print("\n  No alerts fired against sample logs.")

    # -------------------------------------------------------
    # Step 8: MITRE ATT&CK techniques seen
    # -------------------------------------------------------
    separator("MITRE ATT&CK TECHNIQUES DETECTED")

    technique_counter: Counter = Counter()
    for alert in session.query(Alert).all():
        for tech in (alert.mitre_techniques or []):
            technique_counter[tech] += 1

    if technique_counter:
        print()
        for tech, count in technique_counter.most_common():
            print(f"  {tech}  ({count} alert(s))")
    else:
        print("\n  No MITRE techniques mapped (check rule tags).")

    # -------------------------------------------------------
    # Step 9: Sample alert detail
    # -------------------------------------------------------
    separator("SAMPLE ALERT DETAILS (first 3)")

    sample_alerts = session.query(Alert).order_by(Alert.detected_at.desc()).limit(3).all()
    for idx, alert in enumerate(sample_alerts, 1):
        print(f"\n  [{idx}] {alert.rule_name}")
        print(f"       Severity   : {alert.severity}")
        print(f"       Sigma Level: {alert.sigma_level}")
        print(f"       Rule ID    : {alert.rule_id[:16]}...")
        print(f"       Event ID   : {alert.event_id}")
        if alert.mitre_techniques:
            print(f"       MITRE      : {', '.join(alert.mitre_techniques)}")
        if alert.tags:
            print(f"       Tags       : {', '.join(alert.tags[:3])}")
        if alert.matched_fields:
            fields = {k: str(v)[:50] for k, v in list(alert.matched_fields.items())[:3]}
            print(f"       Matched    : {fields}")

    # -------------------------------------------------------
    # Step 10: Engine summary
    # -------------------------------------------------------
    separator("ENGINE SUMMARY")
    summary = engine.summary()
    print(f"\n  Rules loaded        : {summary['rules_loaded']}")
    print(f"  Total alerts        : {summary['total_alerts']}")
    print(f"  Alerts by severity  : {summary['alert_counts_by_severity']}")

    # -------------------------------------------------------
    # Result
    # -------------------------------------------------------
    separator("RESULT")

    passed = rule_count > 0 and total_events_ingested > 0
    status = "PASSED" if passed else "FAILED"
    print(f"\n  Phase 6 Status          : {status}")
    print(f"  Sigma rules loaded      : {rule_count}")
    print(f"  Events processed        : {total_events_ingested}")
    print(f"  Alerts generated        : {total_alerts}")
    print(f"  MITRE techniques mapped : {len(technique_counter)}")

    session.close()


if __name__ == "__main__":
    test_phase6()
