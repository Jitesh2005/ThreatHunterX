"""
ThreatHunterX EVTX Parser.

Parses Windows EVTX files and converts
each event into a Python dictionary.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from pathlib import Path
from typing import Any

# ---------------------------------------------------------
# Third Party
# ---------------------------------------------------------

import xmltodict
from Evtx.Evtx import Evtx

# ---------------------------------------------------------
# Local Imports
# ---------------------------------------------------------

from app.parsers.base import BaseParser


class EVTXParser(BaseParser):
    """
    Parser for Windows Event Log (.evtx) files.
    """

    def parse(self, source: Path) -> list[dict[str, Any]]:
        """
        Parse an EVTX file.

        Parameters
        ----------
        source : Path
            Path to an EVTX file.

        Returns
        -------
        list[dict[str, Any]]
            Parsed events as Python dictionaries.
        """

        if not source.exists():
            raise FileNotFoundError(
                f"EVTX file not found: {source}"
            )

        events: list[dict[str, Any]] = []

        with Evtx(str(source)) as log:

            for record in log.records():

                event = xmltodict.parse(record.xml())

                events.append(event["Event"])

        return events