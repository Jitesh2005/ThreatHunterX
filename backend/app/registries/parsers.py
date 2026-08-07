"""
ThreatHunterX Parser Registry.

Maintains mapping of supported log format names to their parser classes.
"""

from typing import Type
from app.parsers.base import BaseParser
from app.parsers.evtx import EVTXParser
from app.parsers.auditd import AuditdParser


class ParserRegistry:
    """
    Registry for dynamic mapping of log format names to parser classes.
    """

    _parsers: dict[str, Type[BaseParser]] = {
        "evtx": EVTXParser,
        "auditd": AuditdParser,
    }

    @classmethod
    def get(cls, name: str) -> Type[BaseParser]:
        """
        Get a parser class by name.
        """
        name_lower = name.lower()
        if name_lower not in cls._parsers:
            raise KeyError(f"Parser '{name}' not found in registry.")
        return cls._parsers[name_lower]

    @classmethod
    def register(cls, name: str, parser_cls: Type[BaseParser]) -> None:
        """
        Register a new parser class.
        """
        cls._parsers[name.lower()] = parser_cls
