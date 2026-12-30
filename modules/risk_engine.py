"""Transparent rule-based risk summary for the six recorded findings.

This is not an AI model and it does not calculate CVSS scores. It counts
and orders the findings supplied by the recorded lab file.
"""

from __future__ import annotations

from typing import Any

from config import RISK_RULES, SEVERITIES

_RANK = {name: index for index, name in enumerate(SEVERITIES)}


def rules() -> list[dict[str, str]]:
    return list(RISK_RULES)


def count_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {name: 0 for name in SEVERITIES}
    for finding in findings:
        severity = str(finding.get("severity", "")).upper()
        if severity not in counts:
            continue
        counts[severity] += 1
    return counts


def sort_findings(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order by severity, then finding ID. The input list is not modified."""

    def sort_key(finding: dict[str, Any]) -> tuple[int, str]:
        severity = str(finding.get("severity", "")).upper()
        return (_RANK.get(severity, len(_RANK)), str(finding.get("id", "")))

    return sorted(findings, key=sort_key)


def filter_findings(findings: list[dict[str, Any]], severity: str | None) -> list[dict[str, Any]]:
    ordered = sort_findings(findings)
    if not severity or severity == "ALL":
        return ordered
    wanted = severity.upper()
    return [item for item in ordered if str(item.get("severity", "")).upper() == wanted]


def summary_line(findings: list[dict[str, Any]]) -> str:
    counts = count_by_severity(findings)
    return (
        f"Critical: {counts['CRITICAL']}   "
        f"High: {counts['HIGH']}   "
        f"Medium: {counts['MEDIUM']}   "
        f"Low: {counts['LOW']}   "
        f"Informational: {counts['INFORMATIONAL']}"
    )
