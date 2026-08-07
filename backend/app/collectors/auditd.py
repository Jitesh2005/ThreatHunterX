"""
ThreatHunterX Auditd Collector.

Collects Auditd events from structured JSON logs.
"""

from pathlib import Path
from typing import Any
from app.collectors.base import BaseCollector
from app.parsers.auditd import AuditdParser


class AuditdCollector(BaseCollector):
    """
    Collector for Auditd logs.
    """

    def __init__(self) -> None:
        """
        Initialize the collector with an Auditd parser.
        """
        self.parser = AuditdParser()

    def collect(self, source: Path) -> list[dict[str, Any]]:
        """
        Collect Auditd events from a JSON log file.
        """
        if not source.exists():
            raise FileNotFoundError(f"Auditd log source not found: {source}")

        suffix = source.suffix.lower()
        if suffix not in (".json", ".jsonl", ".log", ".txt"):
            raise ValueError(
                f"Unsupported Auditd file type '{suffix}'. "
                f"Only .json, .jsonl, .log, and .txt are supported."
            )

        return self.parser.parse(source)
