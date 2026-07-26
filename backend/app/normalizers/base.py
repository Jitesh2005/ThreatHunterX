"""
ThreatHunterX Base Normalizer.

Defines the interface that every log normalizer
must implement.
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from abc import ABC
from abc import abstractmethod
from typing import Any


class BaseNormalizer(ABC):
    """
    Abstract base class for all log normalizers.
    """

    @abstractmethod
    def normalize(self, raw_event: Any) -> dict:
        """
        Normalize a raw event into ThreatHunterX's
        common event schema.

        Parameters
        ----------
        raw_event : Any
            Raw event collected from a collector.

        Returns
        -------
        dict
            Normalized event.
        """
        raise NotImplementedError