"""
ThreatHunterX Sysmon Normalizer.

Normalizes parsed Sysmon events into the
ThreatHunterX canonical event schema.
"""

from typing import Any

from app.normalizers.base import BaseNormalizer


class SysmonNormalizer(BaseNormalizer):
    """
    Normalizer for Sysmon events.
    """

    def _flatten_event_data(
        self,
        event_data: dict[str, Any],
    ) -> dict[str, str]:

        flattened: dict[str, str] = {}

        if not event_data or not isinstance(event_data, dict):
            return flattened

        data = event_data.get("Data", [])

        if isinstance(data, dict):
            data = [data]

        for item in data:

            name = item.get("@Name")
            value = item.get("#text", "")

            if name:
                flattened[name] = value

        return flattened

    def _extract_system(
        self,
        system: dict[str, Any],
    ) -> dict[str, Any]:

        event_id = system.get("EventID")

        if isinstance(event_id, dict):
            event_id = event_id.get("#text")

        try:
            event_id = int(event_id)
        except (TypeError, ValueError):
            event_id = None

        return {
            "source": "sysmon",
            "event_id": event_id,
            "provider": system.get("Provider", {}).get("@Name"),
            "computer": system.get("Computer"),
            "timestamp": system.get("TimeCreated", {}).get("@SystemTime"),
        }

    def normalize(
        self,
        event: dict[str, Any],
    ) -> dict[str, Any]:

        system = self._extract_system(
            event.get("System", {})
        )

        event_data = self._flatten_event_data(
            event.get("EventData", {})
        )

        event_id = system.get("event_id")

        # Base fields common to all Sysmon events
        normalized = {
            **system,

            # Common execution metadata (often present or useful across events)
            "process_guid": event_data.get("ProcessGuid"),
            "process_id": event_data.get("ProcessId"),
            "image": event_data.get("Image"),
            "user": event_data.get("User"),
            "rule_name": event_data.get("RuleName"),
            "terminal_session_id": event_data.get("TerminalSessionId"),
            "utc_time": event_data.get("UtcTime"),
        }

        # Event-specific fields mapping
        if event_id == 1:
            normalized.update({
                "command_line": event_data.get("CommandLine"),
                "current_directory": event_data.get("CurrentDirectory"),
                "parent_process_guid": event_data.get("ParentProcessGuid"),
                "parent_process_id": event_data.get("ParentProcessId"),
                "parent_image": event_data.get("ParentImage"),
                "parent_command_line": event_data.get("ParentCommandLine"),
                "parent_user": event_data.get("ParentUser"),
                "logon_guid": event_data.get("LogonGuid"),
                "logon_id": event_data.get("LogonId"),
                "integrity_level": event_data.get("IntegrityLevel"),
                "company": event_data.get("Company"),
                "product": event_data.get("Product"),
                "description": event_data.get("Description"),
                "file_version": event_data.get("FileVersion"),
                "original_file_name": event_data.get("OriginalFileName"),
                "hashes": event_data.get("Hashes"),
            })
        elif event_id == 3:
            normalized.update({
                "protocol": event_data.get("Protocol"),
                "initiated": event_data.get("Initiated"),
                "source_is_ipv6": event_data.get("SourceIsIpv6"),
                "source_ip": event_data.get("SourceIp"),
                "source_port": event_data.get("SourcePort"),
                "source_port_name": event_data.get("SourcePortName"),
                "destination_is_ipv6": event_data.get("DestinationIsIpv6"),
                "destination_ip": event_data.get("DestinationIp"),
                "destination_port": event_data.get("DestinationPort"),
                "destination_port_name": event_data.get("DestinationPortName"),
            })
        elif event_id == 7:
            normalized.update({
                "image_loaded": event_data.get("ImageLoaded"),
                "file_version": event_data.get("FileVersion"),
                "description": event_data.get("Description"),
                "product": event_data.get("Product"),
                "company": event_data.get("Company"),
                "original_file_name": event_data.get("OriginalFileName"),
                "hashes": event_data.get("Hashes"),
                "signed": event_data.get("Signed"),
                "signature": event_data.get("Signature"),
                "signature_status": event_data.get("SignatureStatus"),
            })
        elif event_id == 13:
            normalized.update({
                "registry_event_type": event_data.get("EventType"),
                "target_object": event_data.get("TargetObject"),
                "details": event_data.get("Details"),
            })
        elif event_id == 22:
            normalized.update({
                "query_name": event_data.get("QueryName"),
                "query_status": event_data.get("QueryStatus"),
                "query_results": event_data.get("QueryResults"),
            })

        return normalized