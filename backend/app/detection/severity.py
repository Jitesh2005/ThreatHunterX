"""
ThreatHunterX Severity Engine.

Maps Sigma rule severity levels to ThreatHunterX internal severity labels
used throughout the platform (in alerts, dashboards, and reports).

Sigma level → ThreatHunterX severity mapping
---------------------------------------------
informational → Info
low           → Low
medium        → Medium
high          → High
critical      → Critical
(unknown)     → Low  (safe default)
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from typing import ClassVar


# ---------------------------------------------------------
# SeverityEngine
# ---------------------------------------------------------


class SeverityEngine:
    """
    Translates Sigma severity levels to ThreatHunterX severity labels.

    All level comparisons are case-insensitive.

    Class Constants
    ---------------
    SIGMA_TO_THX : dict[str, str]
        The canonical level mapping used by the engine.
    ORDERED_LEVELS : list[str]
        Severity levels ordered from lowest to highest (used for sorting).

    Usage
    -----
    ::

        sev = SeverityEngine.map("high")     # returns "High"
        sev = SeverityEngine.map("CRITICAL") # returns "Critical"
        sev = SeverityEngine.map(None)       # returns "Low"
    """

    SIGMA_TO_THX: ClassVar[dict[str, str]] = {
        "informational": "Info",
        "low": "Low",
        "medium": "Medium",
        "high": "High",
        "critical": "Critical",
    }

    ORDERED_LEVELS: ClassVar[list[str]] = [
        "Info",
        "Low",
        "Medium",
        "High",
        "Critical",
    ]

    DEFAULT_SEVERITY: ClassVar[str] = "Low"

    @classmethod
    def map(cls, sigma_level: str | None) -> str:
        """
        Map a Sigma level string to a ThreatHunterX severity label.

        Parameters
        ----------
        sigma_level : str or None
            The ``level`` field from a Sigma rule. Case-insensitive.
            If None or unrecognised, returns the default severity ('Low').

        Returns
        -------
        str
            One of: 'Info', 'Low', 'Medium', 'High', 'Critical'.

        Examples
        --------
        ::

            SeverityEngine.map("high")          # "High"
            SeverityEngine.map("CRITICAL")      # "Critical"
            SeverityEngine.map("informational") # "Info"
            SeverityEngine.map(None)            # "Low"
            SeverityEngine.map("unknown")       # "Low"
        """
        if not sigma_level:
            return cls.DEFAULT_SEVERITY
        return cls.SIGMA_TO_THX.get(sigma_level.lower().strip(), cls.DEFAULT_SEVERITY)

    @classmethod
    def level_index(cls, severity: str) -> int:
        """
        Return the ordinal position of a ThreatHunterX severity level.

        Useful for sorting alerts from lowest to highest severity.

        Parameters
        ----------
        severity : str
            A ThreatHunterX severity label.

        Returns
        -------
        int
            0 (Info) through 4 (Critical). Returns 0 for unknown labels.
        """
        try:
            return cls.ORDERED_LEVELS.index(severity)
        except ValueError:
            return 0

    @classmethod
    def is_actionable(cls, severity: str) -> bool:
        """
        Return True if the severity level warrants analyst attention.

        Levels considered actionable: Medium, High, Critical.

        Parameters
        ----------
        severity : str
            A ThreatHunterX severity label.

        Returns
        -------
        bool
        """
        return severity in {"Medium", "High", "Critical"}
