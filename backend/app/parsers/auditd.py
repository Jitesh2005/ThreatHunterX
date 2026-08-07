"""
ThreatHunterX Auditd Parser.

Parses Auditd events in either structured JSON/JSONL format
or raw space-separated text log format (.log/.txt) by dynamically
detecting the content structure.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any
from app.parsers.base import BaseParser

# Regex to capture type=... msg=audit(timestamp:serial): ...
# Allows optional node=... prefix.
LINE_RE = re.compile(
    r"(?:node=(?P<node>[^\s]+)\s+)?"
    r"type=(?P<type>[A-Z0-9_]+)\s+"
    r"msg=audit\((?P<epoch>\d+\.\d+):(?P<serial>\d+)\):\s*"
    r"(?P<kv>.*)"
)

# Key-value extraction regex
KV_RE = re.compile(r'(\w+)=(?:"([^"]*)"|\'([^\']*)\'|([^\s]+))')


def decode_hex_value(val: str) -> str:
    """
    Decodes hex-encoded values (like command arguments) from auditd logs.
    """
    if not val:
        return val
    # Strip quotes if present
    if (val.startswith('"') and val.endswith('"')) or (
        val.startswith("'") and val.endswith("'")
    ):
        return val[1:-1]
    # Heuristic for hex encoding: even length, hex characters only
    if len(val) % 2 == 0 and all(c in "0123456789abcdefABCDEF" for c in val):
        try:
            return bytes.fromhex(val).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return val


class AuditdParser(BaseParser):
    """
    Parser for structured Auditd JSON logs and raw Auditd text logs.
    """

    def parse(self, source: Path) -> list[dict[str, Any]]:
        """
        Parse an Auditd source file (JSON, JSONL, or raw space-separated text .log).
        """
        if not source.exists():
            raise FileNotFoundError(f"Auditd file not found: {source}")

        # Auto-detect format based on content
        with open(source, "r", encoding="utf-8") as f:
            first_chars = f.read(100).strip()

        if first_chars.startswith("[") or first_chars.startswith("{"):
            return self._parse_json(source)

        return self._parse_raw_log(source)

    def _parse_json(self, source: Path) -> list[dict[str, Any]]:
        """
        Parse structured JSON/JSONL Auditd logs.
        """
        with open(source, "r", encoding="utf-8") as f:
            content = f.read().strip()

        if not content:
            return []

        if content.startswith("["):
            try:
                events = json.loads(content)
                if isinstance(events, list):
                    return events
                return [events]
            except json.JSONDecodeError as e:
                raise ValueError(f"Failed to parse Auditd JSON array: {e}")
        else:
            events = []
            for line in content.splitlines():
                line = line.strip()
                if line:
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError as e:
                        raise ValueError(f"Failed to parse Auditd JSON line: {e}")
            return events

    def _parse_raw_log(self, source: Path) -> list[dict[str, Any]]:
        """
        Parse raw space-separated text Auditd logs, grouping records by event ID.
        """
        with open(source, "r", encoding="utf-8") as f:
            lines = f.readlines()

        # Dictionary to group records by audit event ID: "epoch:serial"
        groups: dict[str, dict[str, Any]] = {}

        for line in lines:
            line = line.strip()
            if not line:
                continue

            match = LINE_RE.match(line)
            if not match:
                continue

            node = match.group("node")
            record_type = match.group("type")
            epoch_str = match.group("epoch")
            serial_str = match.group("serial")
            kv_str = match.group("kv")

            event_id = f"{epoch_str}:{serial_str}"

            # Parse key-values
            kvs = {}
            for k, v1, v2, v3 in KV_RE.findall(kv_str):
                val = v1 or v2 or v3 or ""
                kvs[k] = decode_hex_value(val)

            if event_id not in groups:
                try:
                    dt = datetime.fromtimestamp(float(epoch_str), timezone.utc)
                    ts = dt.isoformat().replace("+00:00", "Z")
                except Exception:
                    ts = None
                groups[event_id] = {
                    "event_id": event_id,
                    "timestamp": ts,
                    "computer": node or "unknown-linux-vm",
                    "records": {},
                }

            groups[event_id]["records"][record_type] = kvs

        # Flatten and merge the grouped records into flat event dicts
        events = []
        for event_id, group in groups.items():
            records = group["records"]
            ts = group["timestamp"]
            computer = group["computer"]

            merged = {
                "timestamp": ts,
                "computer": computer,
                "source": "auditd",
            }

            if "SYSCALL" in records:
                syscall = records["SYSCALL"]
                merged.update(syscall)

                if "CWD" in records:
                    merged["cwd"] = records["CWD"].get("cwd")

                if "EXECVE" in records:
                    execve = records["EXECVE"]
                    argc_str = execve.get("argc", "0")
                    try:
                        argc = int(argc_str)
                    except ValueError:
                        argc = 0

                    args = []
                    for i in range(argc):
                        arg_key = f"a{i}"
                        if arg_key in execve:
                            args.append(execve[arg_key])
                    merged["arguments"] = args

                    syscall_name = syscall.get("syscall")
                    syscall_num = syscall.get("syscall")
                    if syscall_num in ("59", "322") or syscall_name in (
                        "execve",
                        "execveat",
                    ):
                        merged["record_type"] = "EXECVE"
                    else:
                        merged["record_type"] = "SYSCALL"
                else:
                    merged["record_type"] = "SYSCALL"
            elif "USER_AUTH" in records:
                merged.update(records["USER_AUTH"])
                merged["record_type"] = "USER_AUTH"
            elif "USER_CMD" in records:
                merged.update(records["USER_CMD"])
                merged["record_type"] = "USER_CMD"
            elif "CWD" in records:
                merged.update(records["CWD"])
                merged["record_type"] = "CWD"
            else:
                if records:
                    first_type = list(records.keys())[0]
                    merged.update(records[first_type])
                    merged["record_type"] = first_type
                else:
                    merged["record_type"] = "Unknown"

            events.append(merged)

        return events
