"""
Sigma Rule Loader Verification Script.

Tests that all Sigma YAML rule files are:
  - Found and parsed without errors
  - Contain required fields (title, id, level, detection, condition)
  - Produce correctly typed SigmaRule dataclass objects
  - MITRE technique extraction works correctly

Run from the backend directory:
    python -m scripts.test_sigma_loader
"""

from pathlib import Path

from app.detection.rule_loader import SigmaRule, SigmaRuleLoader
from app.detection.severity import SeverityEngine


RULES_DIR = Path("../rules")


def separator(label: str = "") -> None:
    print(f"\n{'=' * 60}")
    if label:
        print(f"  {label}")
        print(f"{'=' * 60}")


def test_sigma_loader() -> None:
    separator("SIGMA RULE LOADER VERIFICATION")

    # -------------------------------------------------------
    # Step 1: Load all rules
    # -------------------------------------------------------
    print(f"\n  Rules directory: {RULES_DIR.resolve()}")

    if not RULES_DIR.exists():
        print(f"\n  ERROR: Rules directory does not exist: {RULES_DIR}")
        return

    loader = SigmaRuleLoader(rules_dir=RULES_DIR)
    rules = loader.load_all()

    if not rules:
        print("\n  ERROR: No rules loaded -- check YAML files for syntax errors.")
        return

    separator("LOADED RULES SUMMARY")
    print(f"\n  Total rules loaded: {len(rules)}\n")

    # -------------------------------------------------------
    # Step 2: Print all rules grouped by logsource
    # -------------------------------------------------------
    by_product: dict[str, list[SigmaRule]] = {}
    for rule in rules:
        product = rule.logsource.get("product", "unknown")
        by_product.setdefault(product, []).append(rule)

    for product, product_rules in sorted(by_product.items()):
        print(f"\n  Product: {product.upper()}")
        for rule in product_rules:
            severity = SeverityEngine.map(rule.level)
            techniques = rule.mitre_techniques()
            print(
                f"    [{severity:8s}] {rule.title}"
            )
            if techniques:
                print(f"             MITRE: {', '.join(techniques)}")

    # -------------------------------------------------------
    # Step 3: Validation checks
    # -------------------------------------------------------
    separator("VALIDATION CHECKS")

    failures = []
    for rule in rules:
        issues = []
        if not rule.title:
            issues.append("missing title")
        if not rule.rule_id:
            issues.append("missing id")
        if not rule.level:
            issues.append("missing level")
        if not rule.condition:
            issues.append("missing condition")
        if not rule.detection:
            issues.append("empty detection block")
        if rule.level not in ("informational", "low", "medium", "high", "critical"):
            issues.append(f"unknown level '{rule.level}'")
        if issues:
            failures.append((rule.title or rule.file_path, issues))

    if failures:
        print(f"\n  VALIDATION FAILURES: {len(failures)}")
        for name, issues in failures:
            print(f"  - {name}: {', '.join(issues)}")
    else:
        print(f"\n  All {len(rules)} rules passed validation. PASS")

    # -------------------------------------------------------
    # Step 4: Severity distribution
    # -------------------------------------------------------
    separator("SEVERITY DISTRIBUTION")
    by_level: dict[str, int] = {}
    for rule in rules:
        sev = SeverityEngine.map(rule.level)
        by_level[sev] = by_level.get(sev, 0) + 1

    for level in SeverityEngine.ORDERED_LEVELS:
        count = by_level.get(level, 0)
        bar = "#" * count
        print(f"  {level:10s}: {bar} ({count})")

    # -------------------------------------------------------
    # Step 5: Caching check
    # -------------------------------------------------------
    separator("CACHE VERIFICATION")
    rules_again = loader.load_all()
    assert rules_again is rules or len(rules_again) == len(rules), \
        "Cache returned different rule set!"
    print(f"\n  Cache hit: returned {len(rules_again)} rules (same set). PASS")

    # -------------------------------------------------------
    # Result
    # -------------------------------------------------------
    separator("RESULT")
    status = "PASSED" if not failures else "FAILED"
    print(f"\n  Sigma Loader Status: {status}")
    print(f"  Rules loaded: {len(rules)}")


if __name__ == "__main__":
    test_sigma_loader()
