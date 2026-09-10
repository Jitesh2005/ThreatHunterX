"""
ThreatHunterX Sigma Engine.

Public orchestration layer that wires together the Sigma rule loader,
matcher, severity engine, and database persistence into a single API.

The SigmaEngine is the primary entry point for all detection operations
in ThreatHunterX. It accepts normalized events (as Python dicts), runs
them through all loaded Sigma rules, and persists matching results as
Alert database records.

Typical usage
-------------
::

    from pathlib import Path
    from app.detection.sigma_engine import SigmaEngine
    from app.db.session import SessionLocal

    session = SessionLocal()
    engine = SigmaEngine(
        rules_dir=Path("rules/"),
        session=session,
    )
    engine.load_rules()

    # Run against a single event with its database record
    alerts = engine.run_on_event(normalized_event, db_event)

    # Or run against an entire ingested batch
    alerts = engine.run_on_events(normalized_events, db_events)
"""

# ---------------------------------------------------------
# Standard Library
# ---------------------------------------------------------

from pathlib import Path
from typing import Any

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy.orm import Session

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.core.logging import logger
from app.db.repositories.alert import AlertRepository
from app.detection.matcher import SigmaMatcher, MatchResult
from app.detection.rule_loader import SigmaRule, SigmaRuleLoader
from app.detection.severity import SeverityEngine
from app.models.alert import Alert
from app.models.event import Event


class SigmaEngine:
    """
    ThreatHunterX Sigma Detection Engine.

    Orchestrates rule loading, event matching, severity assignment,
    and alert persistence.

    Parameters
    ----------
    rules_dir : Path
        Path to the root directory containing Sigma YAML rule files.
    session : Session
        An active SQLAlchemy database session used to persist alerts.

    Attributes
    ----------
    loader : SigmaRuleLoader
        Handles YAML file scanning and SigmaRule construction.
    matcher : SigmaMatcher | None
        Initialized after ``load_rules()`` is called.
    alert_repo : AlertRepository
        Handles alert database operations.
    """

    def __init__(
        self,
        rules_dir: Path,
        session: Session,
    ) -> None:
        self.rules_dir = Path(rules_dir)
        self.session = session
        self.loader = SigmaRuleLoader(rules_dir=self.rules_dir)
        self.matcher: SigmaMatcher | None = None
        self.alert_repo = AlertRepository(session)
        self._rules: list[SigmaRule] = []

    # ---------------------------------------------------------
    # Initialization
    # ---------------------------------------------------------

    def load_rules(self, force_reload: bool = False) -> int:
        """
        Load Sigma rules from the rules directory.

        Must be called before any ``run_on_*`` method.

        Parameters
        ----------
        force_reload : bool
            If True, clears the rule cache and reloads from disk.

        Returns
        -------
        int
            Number of rules successfully loaded.
        """
        self._rules = self.loader.load_all(force_reload=force_reload)
        self.matcher = SigmaMatcher(rules=self._rules)
        logger.info(
            "SigmaEngine: loaded %d rules from '%s'.",
            len(self._rules),
            self.rules_dir,
        )
        return len(self._rules)

    @property
    def rule_count(self) -> int:
        """Return the number of currently loaded rules."""
        return len(self._rules)

    # ---------------------------------------------------------
    # Detection
    # ---------------------------------------------------------

    def run_on_event(
        self,
        normalized_event: dict[str, Any],
        db_event: Event,
    ) -> list[Alert]:
        """
        Run all loaded Sigma rules against a single normalized event.

        Each matching rule produces one Alert database record.

        Parameters
        ----------
        normalized_event : dict[str, Any]
            A canonical ThreatHunterX normalized event dict.
        db_event : Event
            The database Event record linked to this event.

        Returns
        -------
        list[Alert]
            Alert records created for this event (one per matching rule).

        Raises
        ------
        RuntimeError
            If ``load_rules()`` has not been called.
        """
        if self.matcher is None:
            raise RuntimeError(
                "SigmaEngine.load_rules() must be called before run_on_event()."
            )

        match_results: list[MatchResult] = self.matcher.match(normalized_event)
        alerts: list[Alert] = []

        for result in match_results:
            alert = self._persist_alert(result, db_event)
            alerts.append(alert)

        return alerts

    def run_on_events(
        self,
        normalized_events: list[dict[str, Any]],
        db_events: list[Event],
    ) -> list[Alert]:
        """
        Run detection across a batch of normalized events.

        Parameters
        ----------
        normalized_events : list[dict[str, Any]]
            List of canonical normalized event dicts (same order as db_events).
        db_events : list[Event]
            Corresponding database Event records.

        Returns
        -------
        list[Alert]
            All alerts generated across the entire batch.
        """
        if len(normalized_events) != len(db_events):
            raise ValueError(
                "normalized_events and db_events must have the same length."
            )

        all_alerts: list[Alert] = []

        for norm_event, db_event in zip(normalized_events, db_events):
            event_alerts = self.run_on_event(norm_event, db_event)
            all_alerts.extend(event_alerts)

        logger.info(
            "SigmaEngine: processed %d events, generated %d alerts.",
            len(normalized_events),
            len(all_alerts),
        )
        return all_alerts

    # ---------------------------------------------------------
    # Ingestion + Detection Combined Flow
    # ---------------------------------------------------------

    def detect_from_db(
        self,
        limit: int = 1000,
        offset: int = 0,
    ) -> list[Alert]:
        """
        Run detection against events already stored in the database.

        Queries the most recent events and runs all loaded rules against
        their normalized payloads. Useful for retroactive detection after
        updating Sigma rules.

        Parameters
        ----------
        limit : int
            Maximum number of events to process in this batch.
        offset : int
            Pagination offset for large event sets.

        Returns
        -------
        list[Alert]
            All alerts generated in this detection pass.
        """
        from app.db.repositories.event import EventRepository

        event_repo = EventRepository(self.session)
        db_events = event_repo.search(limit=limit, offset=offset)

        normalized_events = [ev.normalized_log for ev in db_events]

        return self.run_on_events(normalized_events, db_events)

    # ---------------------------------------------------------
    # Internal – Alert Persistence
    # ---------------------------------------------------------

    def _persist_alert(
        self,
        result: MatchResult,
        db_event: Event,
    ) -> Alert:
        """
        Create and persist an Alert from a MatchResult.

        Parameters
        ----------
        result : MatchResult
            The detection match result containing rule and matched fields.
        db_event : Event
            The database Event this alert is linked to.

        Returns
        -------
        Alert
            The newly created and committed Alert record.
        """
        rule = result.rule
        severity = SeverityEngine.map(rule.level)
        techniques = rule.mitre_techniques()

        logger.debug(
            "SigmaEngine: rule '%s' matched event ID %d (severity=%s).",
            rule.title,
            db_event.id,
            severity,
        )

        alert = self.alert_repo.create(
            rule_id=rule.rule_id,
            rule_name=rule.title,
            rule_description=rule.description,
            severity=severity,
            sigma_level=rule.level,
            mitre_techniques=techniques,
            tags=rule.tags,
            matched_fields=result.matched_fields,
            logsource=rule.logsource,
            event_id=db_event.id,
            commit=True,
        )

        return alert

    # ---------------------------------------------------------
    # Reporting
    # ---------------------------------------------------------

    def summary(self) -> dict[str, Any]:
        """
        Return a summary of detection engine state.

        Returns
        -------
        dict[str, Any]
            Keys: rules_loaded, alert_counts_by_severity, total_alerts.
        """
        alert_counts = self.alert_repo.count_by_severity()
        total = self.alert_repo.count_total()

        return {
            "rules_loaded": self.rule_count,
            "total_alerts": total,
            "alert_counts_by_severity": alert_counts,
        }
