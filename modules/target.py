"""Target profile checks and scope confirmation helpers."""

from __future__ import annotations

import ipaddress
from typing import Any

from config import RECORDED_TARGET_IP


def validate_ipv4(value: str) -> tuple[bool, str]:
    """Return whether the text is a usable IPv4 address."""
    text = (value or "").strip()
    if not text:
        return False, "Enter an IPv4 address."
    try:
        parsed = ipaddress.ip_address(text)
    except ValueError:
        return False, "Invalid IP address. Use a dotted IPv4 address such as 192.168.227.128."
    if not isinstance(parsed, ipaddress.IPv4Address):
        return False, "This prototype accepts IPv4 addresses only."
    if parsed.is_multicast or parsed.is_unspecified or parsed.is_reserved or parsed == ipaddress.IPv4Address("255.255.255.255"):
        return False, "That address cannot be used as a lab target."
    return True, "IPv4 address format is valid."


def validate_lab_target(value: str) -> tuple[bool, str]:
    """Accept only private or loopback addresses for a live check.

    Public Internet addresses are refused so the dashboard cannot be pointed
    at an arbitrary external host. Loopback is allowed so the reachability
    control can be demonstrated on the local machine.
    """
    ok, message = validate_ipv4(value)
    if not ok:
        return ok, message
    parsed = ipaddress.ip_address(value.strip())
    if parsed.is_loopback or parsed.is_private:
        return True, "Address is a private or loopback lab address."
    return (
        False,
        "Live checks are limited to private or loopback lab addresses. "
        "This prototype does not scan public Internet hosts.",
    )


def validate_profile_fields(fields: dict[str, str]) -> list[str]:
    """Collect friendly problems for the Target & Scope form."""
    problems: list[str] = []
    required = {
        "target_name": "Target name",
        "testing_machine": "Testing machine",
        "testing_date": "Testing date",
        "faculty": "Faculty",
        "group": "Project group",
    }
    for key, label in required.items():
        if not str(fields.get(key, "")).strip():
            problems.append(f"{label} is required.")
    ip_ok, ip_message = validate_lab_target(fields.get("target_ip", ""))
    if not ip_ok:
        problems.append(f"Target IP: {ip_message}")
    tester_ok, tester_message = validate_ipv4(fields.get("tester_ip", ""))
    if not tester_ok:
        problems.append(f"Tester IP: {tester_message}")
    return problems


def profile_differs_from_recording(profile: dict[str, Any]) -> bool:
    """True when the form IP is no longer the recorded Metasploitable address."""
    current = str(profile.get("target_ip", "")).strip()
    return current != RECORDED_TARGET_IP
