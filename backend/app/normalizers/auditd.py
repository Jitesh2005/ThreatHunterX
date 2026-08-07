"""
ThreatHunterX Auditd Normalizer.

Normalizes Auditd JSON events into the canonical ThreatHunterX event schema.
"""

from typing import Any
from app.normalizers.base import BaseNormalizer


class AuditdNormalizer(BaseNormalizer):
    """
    Normalizer for Auditd events.
    """

    def normalize(self, raw_event: dict[str, Any]) -> dict[str, Any]:
        """
        Normalize a raw Auditd event into the canonical schema.
        """
        event_type = raw_event.get("record_type") or raw_event.get("type") or "Unknown"

        normalized = {
            "source": "auditd",
            "event_type": event_type,
            "event_id": event_type,  # Align event_id with event_type for Linux logs
            "timestamp": raw_event.get("timestamp"),
            "computer": raw_event.get("computer") or "unknown-linux-vm",

            # Common canonical execution metadata
            "process_id": raw_event.get("pid"),
            "parent_process_id": raw_event.get("ppid"),
            "image": raw_event.get("exe") or raw_event.get("comm"),
            "command_line": None,
            "user": raw_event.get("uid") or raw_event.get("user"),
        }

        # Populate command line based on args or cmd string
        arguments = raw_event.get("arguments")
        if isinstance(arguments, list):
            normalized["command_line"] = " ".join(str(arg) for arg in arguments)
        elif raw_event.get("cmd"):
            normalized["command_line"] = raw_event.get("cmd")
        elif raw_event.get("command_line"):
            normalized["command_line"] = raw_event.get("command_line")

        # Specific mappings for different event types
        if event_type == "CWD":
            normalized["current_directory"] = raw_event.get("cwd")
        elif event_type == "PATH":
            normalized["current_directory"] = raw_event.get("cwd")
            paths = raw_event.get("paths")
            if isinstance(paths, list) and len(paths) > 0:
                normalized["target_object"] = paths[0].get("name")
        elif event_type == "USER_AUTH":
            normalized.update({
                "source_ip": raw_event.get("addr") or raw_event.get("hostname"),
                "status": raw_event.get("res"),
                "user": raw_event.get("acct") or raw_event.get("user") or raw_event.get("uid"),
            })
        elif event_type == "USER_CMD":
            normalized.update({
                "current_directory": raw_event.get("cwd"),
                "status": raw_event.get("res"),
            })

        return normalized
