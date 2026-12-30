"""Explanations for recorded account, privilege, and configuration observations.

These helpers describe the imported lab notes. They do not open a database
connection and they do not create new finding IDs.
"""

from __future__ import annotations

from typing import Any

from config import PASSWORD_CAVEAT, WILDCARD_EXPLANATION


def analyse_account(username: str, host: str, observation: str) -> dict[str, Any]:
    """Label a manually entered account observation without adding a finding."""
    flags: list[str] = []
    host_text = (host or "").strip()
    observed = (observation or "").strip()
    lowered = observed.lower()
    if host_text == "%":
        flags.append("Wildcard host matching (%)")
    if "empty password" in lowered or "length(password) = 0" in lowered or "length(password)=0" in lowered:
        flags.append("Empty password field language is present")
    if flags:
        suggested = "HIGH"
        reason = "The note matches a recorded project rule (wildcard host and/or an empty password field)."
    else:
        suggested = "INFORMATIONAL"
        reason = "The note does not match the recorded wildcard or empty-password-field rules."
    return {
        "username": username.strip() or "(blank username)",
        "host": host_text or "(blank host)",
        "flags": flags,
        "suggested_severity": suggested,
        "reason": reason,
        "disclaimer": (
            "This is an analysis label for the note you entered. "
            "It does not create a new project finding and it does not test a password. "
            + PASSWORD_CAVEAT
        ),
    }


def wildcard_help() -> str:
    return WILDCARD_EXPLANATION


def grant_is_critical_guest(statement: str) -> bool:
    """The one critical pattern recorded in the lab: guest + global grant + delegation."""
    upper = statement.upper()
    return "GUEST" in upper and "ALL PRIVILEGES" in upper and "GRANT OPTION" in upper
