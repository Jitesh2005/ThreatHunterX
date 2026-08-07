"""
ThreatHunterX Normalizer Registry.

Maintains mapping of supported log source names to their normalizer classes.
"""

from typing import Type
from app.normalizers.base import BaseNormalizer
from app.normalizers.sysmon import SysmonNormalizer
from app.normalizers.auditd import AuditdNormalizer


class NormalizerRegistry:
    """
    Registry for dynamic mapping of log source names to normalizer classes.
    """

    _normalizers: dict[str, Type[BaseNormalizer]] = {
        "sysmon": SysmonNormalizer,
        "auditd": AuditdNormalizer,
    }

    @classmethod
    def get(cls, name: str) -> Type[BaseNormalizer]:
        """
        Get a normalizer class by name.
        """
        name_lower = name.lower()
        if name_lower not in cls._normalizers:
            raise KeyError(f"Normalizer '{name}' not found in registry.")
        return cls._normalizers[name_lower]

    @classmethod
    def register(cls, name: str, normalizer_cls: Type[BaseNormalizer]) -> None:
        """
        Register a new normalizer class.
        """
        cls._normalizers[name.lower()] = normalizer_cls
