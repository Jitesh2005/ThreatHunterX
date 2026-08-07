"""
ThreatHunterX Sysmon EVTX Collector.

Collects Sysmon events from native
Windows EVTX log files.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from pathlib import Path
from typing import Any

# ---------------------------------------------------------
# Local Imports
# ---------------------------------------------------------

from app.collectors.base import BaseCollector
from app.parsers.evtx import EVTXParser


class SysmonEVTXCollector(BaseCollector):
    """
    Collector for Sysmon EVTX files.
    """

    def __init__(self) -> None:
        """
        Initialize the EVTX parser.
        """

        self.parser = EVTXParser()

    def collect(
        self,
        source: Path,
    ) -> list[dict[str, Any]]:
        """
        Collect Sysmon events from an EVTX file.

        Parameters
        ----------
        source : Path
            Path to the Sysmon EVTX file.

        Returns
        -------
        list[dict[str, Any]]
            Parsed Sysmon events.
        """

        if not source.exists():
            raise FileNotFoundError(
                f"Sysmon EVTX file not found: {source}"
            )

        return self.parser.parse(source)