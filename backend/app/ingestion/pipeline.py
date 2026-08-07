"""
ThreatHunterX Ingestion Pipeline.

Coordinates collectors and normalizers to produce
canonical ThreatHunterX events.
"""

from pathlib import Path
from typing import Any

from app.registries.collectors import CollectorRegistry
from app.registries.normalizers import NormalizerRegistry


class DynamicCollector:
    """
    Proxy collector that selects the real collector dynamically based on file type.
    """

    def collect(self, source: Path) -> list[Any]:
        suffix = source.suffix.lower()
        if suffix == ".evtx":
            collector_cls = CollectorRegistry.get("sysmon")
        elif suffix in (".json", ".jsonl", ".log", ".txt"):
            collector_cls = CollectorRegistry.get("auditd")
        else:
            raise ValueError(f"No collector registered for file suffix '{suffix}'")
        return collector_cls().collect(source)


class DynamicNormalizer:
    """
    Proxy normalizer that selects the real normalizer dynamically based on event fields.
    """

    def normalize(self, raw_event: dict[str, Any]) -> dict[str, Any]:
        # Determine if it's Sysmon or Auditd
        if "System" in raw_event or "EventData" in raw_event:
            normalizer_cls = NormalizerRegistry.get("sysmon")
        else:
            normalizer_cls = NormalizerRegistry.get("auditd")
        return normalizer_cls().normalize(raw_event)


class IngestionPipeline:
    """
    ThreatHunterX ingestion pipeline.
    """

    def __init__(self) -> None:
        self.collector = DynamicCollector()
        self.normalizer = DynamicNormalizer()

    def run(
        self,
        file_path: Path,
    ) -> list[dict[str, Any]]:
        """
        Run the complete ingestion pipeline.

        Parameters
        ----------
        file_path : Path
            Path to a Sysmon EVTX file or Auditd JSON log.

        Returns
        -------
        list[dict[str, Any]]
            Canonical ThreatHunterX events.
        """
        parsed_events = self.collector.collect(file_path)

        normalized_events = [
            self.normalizer.normalize(event)
            for event in parsed_events
        ]

        return normalized_events