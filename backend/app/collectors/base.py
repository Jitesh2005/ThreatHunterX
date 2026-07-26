"""
ThreatHunterX Base Collector.

Defines the interface that every log collector
must implement.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from abc import ABC
from abc import abstractmethod
from pathlib import Path
from typing import Any

# ---------------------------------------------------------
# Base Collector
# ---------------------------------------------------------


class BaseCollector(ABC):
    """
    Abstract base class for all collectors.
    """

    @abstractmethod
    def collect(self, source: Path) -> list[Any]:
        """
        Read events from the provided source.

        Parameters
        ----------
        source : Path
            Path to the log source.

        Returns
        -------
        list[Any]
            Raw events collected from the source.
        """
        raise NotImplementedError