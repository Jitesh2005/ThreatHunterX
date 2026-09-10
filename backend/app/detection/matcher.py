"""
ThreatHunterX Sigma Matcher.

Evaluates normalized events against loaded Sigma rules and returns
MatchResult objects for every rule that fires.

Supported detection features
-----------------------------
Field matching
  - Exact string match (case-insensitive)
  - List of values (OR logic by default)
  - Modifier ``|contains``
  - Modifier ``|startswith``
  - Modifier ``|endswith``
  - Modifier ``|contains|all`` (all items in the list must match)
  - Modifier ``|re`` (Python regex)
  - Wildcard ``*`` in values (converted to ``.*`` regex)
  - Integer fields (numeric equality)

Condition syntax
  - ``selection``                  – named group
  - ``keywords``                   – list of strings to search all fields
  - ``all of them``                – all named groups must match
  - ``1 of them``                  – at least one named group must match
  - ``not X``                      – logical NOT
  - ``X and Y``                    – logical AND
  - ``X or Y``                     – logical OR
  - ``X and not Y``                – AND-NOT combination
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

import logging
import re
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.core.logging import logger
from app.detection.rule_loader import SigmaRule


# ---------------------------------------------------------
# MatchResult Dataclass
# ---------------------------------------------------------


@dataclass
class MatchResult:
    """
    Represents a successful match between a Sigma rule and an event.

    Attributes
    ----------
    rule : SigmaRule
        The Sigma rule that fired.
    matched_fields : dict[str, Any]
        Snapshot of the event fields that contributed to the match.
        Used for alert context and analyst investigation.
    """

    rule: SigmaRule
    matched_fields: dict[str, Any] = field(default_factory=dict)

    def __repr__(self) -> str:
        return (
            f"<MatchResult(rule='{self.rule.title}', "
            f"fields={list(self.matched_fields.keys())})>"
        )


# ---------------------------------------------------------
# SigmaMatcher
# ---------------------------------------------------------


class SigmaMatcher:
    """
    Evaluates a list of Sigma rules against a single normalized event.

    Parameters
    ----------
    rules : list[SigmaRule]
        Pre-loaded Sigma rules to evaluate.

    Usage
    -----
    ::

        matcher = SigmaMatcher(rules=loader.load_all())
        results = matcher.match(normalized_event)
        for result in results:
            print(result.rule.title, result.matched_fields)
    """

    def __init__(self, rules: list[SigmaRule]) -> None:
        self.rules = rules

    # ---------------------------------------------------------
    # Public API
    # ---------------------------------------------------------

    def match(self, event: dict[str, Any]) -> list[MatchResult]:
        """
        Evaluate all loaded rules against a normalized event.

        Parameters
        ----------
        event : dict[str, Any]
            A ThreatHunterX canonical normalized event dictionary.

        Returns
        -------
        list[MatchResult]
            All rules that matched the event, with contributing fields.
        """
        results: list[MatchResult] = []
        for rule in self.rules:
            try:
                result = self._evaluate_rule(rule, event)
                if result is not None:
                    results.append(result)
            except Exception as exc:
                logger.debug(
                    "SigmaMatcher: error evaluating rule '%s': %s",
                    rule.title,
                    exc,
                )
        return results

    # ---------------------------------------------------------
    # Rule Evaluation
    # ---------------------------------------------------------

    def _evaluate_rule(
        self,
        rule: SigmaRule,
        event: dict[str, Any],
    ) -> MatchResult | None:
        """
        Evaluate a single Sigma rule against an event.

        Returns a MatchResult if the condition is satisfied, else None.
        """
        detection = rule.detection
        condition = rule.condition.strip()

        if not condition or not detection:
            return None

        # Evaluate each named detection group into a boolean + matched fields
        group_results: dict[str, bool] = {}
        group_fields: dict[str, dict[str, Any]] = {}

        for group_name, group_value in detection.items():
            matched, matched_fields = self._evaluate_group(
                group_name, group_value, event
            )
            group_results[group_name] = matched
            group_fields[group_name] = matched_fields

        # Resolve the condition string
        matched = self._resolve_condition(condition, group_results)

        if not matched:
            return None

        # Collect matched fields from all groups that fired
        all_matched: dict[str, Any] = {}
        for gname, gmatched in group_results.items():
            if gmatched:
                all_matched.update(group_fields[gname])

        return MatchResult(rule=rule, matched_fields=all_matched)

    # ---------------------------------------------------------
    # Group Evaluation
    # ---------------------------------------------------------

    def _evaluate_group(
        self,
        group_name: str,
        group_value: Any,
        event: dict[str, Any],
    ) -> tuple[bool, dict[str, Any]]:
        """
        Evaluate a single named detection group.

        A group can be:
        - A dict of field:value pairs (standard selection)
        - A list of strings (keywords search across all fields)

        Returns
        -------
        tuple[bool, dict[str, Any]]
            (matched, matched_fields_snapshot)
        """
        matched_fields: dict[str, Any] = {}

        if isinstance(group_value, list):
            # keywords group — search all event values for any of the strings
            matched = self._match_keywords(group_value, event)
            if matched:
                matched_fields["__keywords__"] = group_value
            return matched, matched_fields

        if isinstance(group_value, dict):
            # Standard selection group — ALL field conditions must match (AND)
            for field_expr, expected in group_value.items():
                field_name, modifiers = self._parse_field_expr(field_expr)
                event_value = self._resolve_event_field(field_name, event)
                field_matched = self._match_field(
                    event_value, expected, modifiers
                )
                if not field_matched:
                    return False, {}
                # Record the matched event value
                matched_fields[field_name] = event_value

            return True, matched_fields

        # Unknown group structure — skip
        return False, {}

    def _match_keywords(
        self,
        keywords: list[Any],
        event: dict[str, Any],
    ) -> bool:
        """
        Check whether any keyword from the list appears in any event field value.
        """
        event_text = " ".join(
            str(v).lower() for v in event.values() if v is not None
        )
        for kw in keywords:
            if str(kw).lower() in event_text:
                return True
        return False

    # ---------------------------------------------------------
    # Field Matching
    # ---------------------------------------------------------

    def _parse_field_expr(self, field_expr: str) -> tuple[str, list[str]]:
        """
        Split a Sigma field expression into (field_name, modifiers).

        Example
        -------
        ``"command_line|contains|all"``  →  ``("command_line", ["contains", "all"])``
        ``"event_id"``                   →  ``("event_id", [])``
        """
        parts = field_expr.split("|")
        field_name = parts[0].strip()
        modifiers = [m.lower().strip() for m in parts[1:] if m.strip()]
        return field_name, modifiers

    def _resolve_event_field(
        self,
        field_name: str,
        event: dict[str, Any],
    ) -> Any:
        """
        Retrieve a field value from the event, case-insensitively.

        Tries the exact field name first, then lowercase, then
        searches all keys case-insensitively as a fallback.
        """
        if field_name in event:
            return event[field_name]
        if field_name.lower() in event:
            return event[field_name.lower()]
        for key in event:
            if key.lower() == field_name.lower():
                return event[key]
        return None

    def _match_field(
        self,
        event_value: Any,
        expected: Any,
        modifiers: list[str],
    ) -> bool:
        """
        Apply modifiers and match ``event_value`` against ``expected``.

        The ``expected`` value can be:
        - A scalar (str, int, bool)
        - A list of scalars (OR logic, unless ``all`` modifier is present)
        """
        # Handle None event values
        if event_value is None:
            # Only match if expected is also None
            if isinstance(expected, list):
                return None in expected
            return expected is None

        has_all = "all" in modifiers
        active_mods = [m for m in modifiers if m != "all"]

        if isinstance(expected, list):
            if has_all:
                # ALL items in the list must match (AND)
                return all(
                    self._match_single_value(event_value, item, active_mods)
                    for item in expected
                )
            else:
                # ANY item in the list matches (OR)
                return any(
                    self._match_single_value(event_value, item, active_mods)
                    for item in expected
                )

        return self._match_single_value(event_value, expected, active_mods)

    def _match_single_value(
        self,
        event_value: Any,
        expected: Any,
        modifiers: list[str],
    ) -> bool:
        """
        Match a single scalar event value against a single expected value
        using the given modifiers.

        Supported modifiers: contains, startswith, endswith, re.
        Wildcards (``*``) in values are converted to regex ``.*``.
        """
        # Integer / bool exact match
        if isinstance(expected, (int, bool)) and not isinstance(expected, str):
            try:
                return int(event_value) == int(expected)
            except (TypeError, ValueError):
                return str(event_value).lower() == str(expected).lower()

        ev_str = str(event_value).lower()
        ex_str = str(expected).lower()

        if "re" in modifiers:
            try:
                return bool(re.search(ex_str, ev_str, re.IGNORECASE))
            except re.error:
                return False

        if "contains" in modifiers:
            return ex_str in ev_str

        if "startswith" in modifiers:
            return ev_str.startswith(ex_str)

        if "endswith" in modifiers:
            return ev_str.endswith(ex_str)

        # Wildcard support: convert * → .*
        if "*" in ex_str:
            pattern = re.escape(ex_str).replace(r"\*", ".*")
            try:
                return bool(re.fullmatch(pattern, ev_str, re.IGNORECASE))
            except re.error:
                return False

        # Default: case-insensitive exact match
        return ev_str == ex_str

    # ---------------------------------------------------------
    # Condition Resolution
    # ---------------------------------------------------------

    def _resolve_condition(
        self,
        condition: str,
        group_results: dict[str, bool],
    ) -> bool:
        """
        Evaluate a Sigma condition string against group match results.

        Handles: named groups, 'all of them', '1 of them',
                 'not X', 'X and Y', 'X or Y', 'X and not Y'.

        Parameters
        ----------
        condition : str
            The raw condition string from the Sigma rule.
        group_results : dict[str, bool]
            Maps group name → whether it matched.

        Returns
        -------
        bool
            Whether the overall condition is satisfied.
        """
        cond = condition.strip()

        # --- Aggregate conditions ---
        if cond == "all of them":
            return all(group_results.values())

        if re.match(r"^1 of them$", cond, re.IGNORECASE):
            return any(group_results.values())

        # --- Parse compound conditions (and/or/not) ---
        # We resolve token by token from left to right
        tokens = self._tokenize_condition(cond)
        return self._evaluate_tokens(tokens, group_results)

    def _tokenize_condition(self, condition: str) -> list[str]:
        """
        Split a condition string into tokens (group names, and, or, not).
        """
        # Normalize whitespace
        cond = re.sub(r"\s+", " ", condition.strip())
        tokens = []
        for token in cond.split(" "):
            token = token.strip()
            if token:
                tokens.append(token)
        return tokens

    def _evaluate_tokens(
        self,
        tokens: list[str],
        group_results: dict[str, bool],
    ) -> bool:
        """
        Evaluate a flat list of tokens (logical NOT is applied immediately
        to the next token; AND/OR are evaluated left-to-right).
        """
        if not tokens:
            return False

        result = self._resolve_token(tokens[0], group_results)
        i = 1

        while i < len(tokens):
            op = tokens[i].lower()
            i += 1

            if op == "and":
                if i < len(tokens):
                    right_token = tokens[i]
                    i += 1
                    # Handle 'and not X'
                    if right_token.lower() == "not" and i < len(tokens):
                        right_token = tokens[i]
                        i += 1
                        right = not self._resolve_token(right_token, group_results)
                    else:
                        right = self._resolve_token(right_token, group_results)
                    result = result and right

            elif op == "or":
                if i < len(tokens):
                    right_token = tokens[i]
                    i += 1
                    right = self._resolve_token(right_token, group_results)
                    result = result or right

            elif op == "not":
                if i < len(tokens):
                    right_token = tokens[i]
                    i += 1
                    result = result and (
                        not self._resolve_token(right_token, group_results)
                    )

        return result

    def _resolve_token(
        self,
        token: str,
        group_results: dict[str, bool],
    ) -> bool:
        """
        Resolve a single condition token to a boolean.

        Handles:
        - ``not X`` – negation of the next group
        - ``group_name`` – direct group lookup
        """
        token = token.strip()

        if token.lower() == "not":
            return False  # bare 'not' without operand

        # NOT prefix
        if token.lower().startswith("not "):
            group_name = token[4:].strip()
            return not group_results.get(group_name, False)

        return group_results.get(token, False)
