"""
ThreatHunterX Collector Registry.

Maintains mapping of supported log source names to their collector classes.
"""

from typing import Type
from app.collectors.base import BaseCollector
from app.collectors.sysmon_evtx import SysmonEVTXCollector
from app.collectors.auditd import AuditdCollector


class CollectorRegistry:
    """
    Registry for dynamic mapping of log source names to collector classes.
    """

    _collectors: dict[str, Type[BaseCollector]] = {
        "sysmon": SysmonEVTXCollector,
        "auditd": AuditdCollector,
    }

    @classmethod
    def get(cls, name: str) -> Type[BaseCollector]:
        """
        Get a collector class by name.
        """
        name_lower = name.lower()
        if name_lower not in cls._collectors:
            raise KeyError(f"Collector '{name}' not found in registry.")
        return cls._collectors[name_lower]

    @classmethod
    def register(cls, name: str, collector_cls: Type[BaseCollector]) -> None:
        """
        Register a new collector class.
        """
        cls._collectors[name.lower()] = collector_cls
