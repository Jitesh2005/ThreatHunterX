"""
ThreatHunterX Parsers Package.
"""

from app.parsers.base import BaseParser
from app.parsers.auditd import AuditdParser

__all__ = [
    "BaseParser",
    "AuditdParser",
]