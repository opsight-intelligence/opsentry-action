"""
Redaction of sensitive values in scanner findings.
SEC-001 (hardcoded secret), SEC-006 (connection string) and GOV-007 (client data) findings match
lines whose interesting part is the value itself, so their code snippet is
replaced by a fixed marker while the rule, file and line are kept.
Reports, PR comments and job summaries all go through redact_finding.
"""

from typing import Final

REDACTED_RULE_IDS: Final[frozenset[str]] = frozenset({"SEC-001", "SEC-006", "GOV-007"})
REDACTED_MARKER: Final[str] = "value redacted"


def redacted_snippet(match_name: str) -> str:
    """Snippet text for a finding whose matched value must not be shown."""
    return f"{match_name} ({REDACTED_MARKER})"


def redact_finding(finding: dict) -> dict:
    """Return a copy of a finding dict with its snippet masked if its rule needs it."""
    if finding.get("rule_id") not in REDACTED_RULE_IDS:
        return finding
    name = str(finding.get("rule_name", "")).split(":", 1)[-1].strip() or "match"
    return {**finding, "code_snippet": redacted_snippet(name)}
