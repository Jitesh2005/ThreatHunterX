"""
ThreatHunterX Sigma Rule Loader.

Recursively scans a rules directory for YAML Sigma rule files,
parses them into SigmaRule dataclass instances, and caches them
for use by the detection engine.

Supported Sigma features
------------------------
- Single rules per file and multi-rule files (``---`` separated documents)
- Rule metadata: title, id, description, status, level, author, tags
- logsource block (product, category, service)
- detection block with named selection groups and condition string
- All field modifiers: contains, startswith, endswith, re (regex), all
- Condition syntax: selection, keywords, all of them, 1 of them,
  not X, X and Y, X or Y
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

import logging
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

import yaml

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.core.logging import logger


# ---------------------------------------------------------
# SigmaRule Dataclass
# ---------------------------------------------------------


@dataclass
class SigmaRule:
    """
    A parsed Sigma detection rule.

    Attributes
    ----------
    rule_id : str
        Unique rule identifier (UUID string from the YAML ``id`` field,
        or auto-generated if absent).
    title : str
        Human-readable rule title.
    description : str
        Rule description string.
    status : str
        Rule status (e.g., 'experimental', 'stable', 'test').
    level : str
        Sigma severity level (informational/low/medium/high/critical).
    author : str
        Rule author.
    tags : list[str]
        List of Sigma tags (e.g., ['attack.execution', 'attack.t1059']).
    logsource : dict[str, str]
        Sigma logsource block keys (product, category, service).
    detection : dict[str, Any]
        Parsed detection block containing named groups and a 'condition' key.
    condition : str
        The raw condition string from the detection block.
    file_path : str
        Absolute path of the YAML file this rule was loaded from.
    """

    rule_id: str
    title: str
    description: str = ""
    status: str = "experimental"
    level: str = "medium"
    author: str = ""
    tags: list[str] = field(default_factory=list)
    logsource: dict[str, str] = field(default_factory=dict)
    detection: dict[str, Any] = field(default_factory=dict)
    condition: str = ""
    file_path: str = ""

    def mitre_techniques(self) -> list[str]:
        """
        Extract MITRE ATT&CK technique IDs from the rule tags.

        Filters tags matching the pattern 'attack.tNNNN' or 'attack.tNNNN.NNN'
        and converts them to uppercase standard notation (e.g., 'T1059.001').

        Returns
        -------
        list[str]
            Sorted list of MITRE technique IDs.
        """
        techniques = []
        for tag in self.tags:
            lower = tag.lower()
            if lower.startswith("attack.t") and len(lower) > 8 and lower[8].isdigit():
                raw = lower[7:]  # strip 'attack.'
                techniques.append(raw.upper())
        return sorted(set(techniques))

    def __repr__(self) -> str:
        return (
            f"<SigmaRule(id='{self.rule_id[:8]}...', "
            f"title='{self.title}', level='{self.level}')>"
        )


# ---------------------------------------------------------
# SigmaRuleLoader
# ---------------------------------------------------------


class SigmaRuleLoader:
    """
    Loads and caches Sigma rules from a directory tree.

    Scans recursively for ``.yml`` and ``.yaml`` files, parses each
    document (multi-document YAML files separated by ``---`` are
    supported), and returns a list of :class:`SigmaRule` objects.

    Parameters
    ----------
    rules_dir : Path
        Root directory to scan for Sigma rule files.

    Usage
    -----
    ::

        loader = SigmaRuleLoader(Path("rules/"))
        rules = loader.load_all()
        print(f"Loaded {len(rules)} Sigma rules.")
    """

    def __init__(self, rules_dir: Path) -> None:
        self.rules_dir = Path(rules_dir)
        self._cache: list[SigmaRule] = []
        self._loaded: bool = False

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    def load_all(self, force_reload: bool = False) -> list[SigmaRule]:
        """
        Load all Sigma rules from the rules directory.

        Results are cached after the first call; pass ``force_reload=True``
        to clear the cache and re-scan the directory.

        Parameters
        ----------
        force_reload : bool
            If True, clears cache and reloads all rules from disk.

        Returns
        -------
        list[SigmaRule]
            All successfully parsed Sigma rules.
        """
        if self._loaded and not force_reload:
            return self._cache

        if not self.rules_dir.exists():
            logger.warning(
                "SigmaRuleLoader: rules directory does not exist: %s",
                self.rules_dir,
            )
            return []

        self._cache = []
        rule_files = list(self.rules_dir.rglob("*.yml")) + list(
            self.rules_dir.rglob("*.yaml")
        )

        logger.info(
            "SigmaRuleLoader: scanning %d rule files in '%s'",
            len(rule_files),
            self.rules_dir,
        )

        for rule_file in sorted(rule_files):
            rules = self._load_file(rule_file)
            self._cache.extend(rules)

        self._loaded = True
        logger.info(
            "SigmaRuleLoader: loaded %d Sigma rules total.",
            len(self._cache),
        )
        return self._cache

    def get_by_id(self, rule_id: str) -> Optional[SigmaRule]:
        """
        Retrieve a cached rule by its rule ID.

        Parameters
        ----------
        rule_id : str
            The Sigma rule UUID to look up.

        Returns
        -------
        SigmaRule or None
        """
        for rule in self._cache:
            if rule.rule_id == rule_id:
                return rule
        return None

    def get_by_level(self, level: str) -> list[SigmaRule]:
        """
        Return all cached rules matching a specific Sigma level.

        Parameters
        ----------
        level : str
            Sigma level string (e.g., 'high', 'critical').

        Returns
        -------
        list[SigmaRule]
        """
        return [r for r in self._cache if r.level.lower() == level.lower()]

    @property
    def count(self) -> int:
        """Return the number of loaded rules."""
        return len(self._cache)

    # ---------------------------------------------------------
    # Internal Parsing
    # ---------------------------------------------------------

    def _load_file(self, rule_file: Path) -> list[SigmaRule]:
        """
        Parse one YAML file and return all rules it contains.

        Multi-document YAML files (``---`` separated) are fully supported.
        Parse errors are logged and the file is skipped gracefully.
        """
        rules: list[SigmaRule] = []
        try:
            text = rule_file.read_text(encoding="utf-8")
            documents = list(yaml.safe_load_all(text))
            for doc in documents:
                if not isinstance(doc, dict):
                    continue
                rule = self._parse_rule(doc, rule_file)
                if rule:
                    rules.append(rule)
        except Exception as exc:
            logger.warning(
                "SigmaRuleLoader: failed to parse '%s': %s",
                rule_file,
                exc,
            )
        return rules

    def _parse_rule(
        self,
        doc: dict[str, Any],
        rule_file: Path,
    ) -> Optional[SigmaRule]:
        """
        Convert a raw YAML document dict into a SigmaRule dataclass.

        Returns None if the document is not a valid Sigma rule.
        """
        title = doc.get("title", "").strip()
        if not title:
            return None  # Not a valid Sigma rule document

        detection_raw = doc.get("detection", {})
        if not isinstance(detection_raw, dict):
            return None

        condition = str(detection_raw.get("condition", "")).strip()

        # Build the detection dict without the condition key
        detection: dict[str, Any] = {
            k: v for k, v in detection_raw.items() if k != "condition"
        }

        rule_id = str(doc.get("id", uuid.uuid4()))

        return SigmaRule(
            rule_id=rule_id,
            title=title,
            description=str(doc.get("description", "")).strip(),
            status=str(doc.get("status", "experimental")),
            level=str(doc.get("level", "medium")).lower().strip(),
            author=str(doc.get("author", "")),
            tags=doc.get("tags", []) or [],
            logsource=doc.get("logsource", {}) or {},
            detection=detection,
            condition=condition,
            file_path=str(rule_file),
        )
