"""
ThreatHunterX Sysmon Collector.

Reads Sysmon events from JSON files.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

import json
from pathlib import Path
from typing import Any

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.collectors.base import BaseCollector


class SysmonCollector(BaseCollector):
    """
    Collects Sysmon events from a JSON file.
    """

    def collect(self, source: Path) -> list[Any]:
        """
        Read Sysmon events from a JSON file.

        Parameters
        ----------
        source : Path
            Path to the Sysmon JSON file.

        Returns
        -------
        list[Any]
            List of raw Sysmon events.
        """

        if not source.exists():
            raise FileNotFoundError(
                f"Sysmon log file not found: {source}"
            )

        with source.open(
            mode="r",
            encoding="utf-8",
        ) as file:

            data = json.load(file)

        if isinstance(data, list):
            return data

        return [data]