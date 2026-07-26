"""
ThreatHunterX Base Parser.

Defines the interface that every parser
must implement.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from abc import ABC
from abc import abstractmethod
from pathlib import Path
from typing import Any


class BaseParser(ABC):
    """
    Abstract base class for all parsers.
    """

    @abstractmethod
    def parse(self, source: Path) -> list[Any]:
        """
        Parse a log source into raw Python objects.

        Parameters
        ----------
        source : Path
            Path to the input file.

        Returns
        -------
        list[Any]
            Parsed raw events.
        """
        raise NotImplementedError