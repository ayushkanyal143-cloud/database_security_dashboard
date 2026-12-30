"""Safe database-service checks for an authorised lab target.

The only network actions in this module are:
- a TCP connect to port 3306
- nmap -sV -p 3306
- nmap -p 3306 --script mysql-info

Commands are argument lists. shell=True is never used. The module refuses
any command that is not one of the two approved Nmap checks.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import sys
from datetime import datetime
from typing import Any

from modules.target import validate_lab_target

DATABASE_PORT = 3306
NMAP_TIMEOUT_SECONDS = 120
CONNECT_TIMEOUT_SECONDS = 3.0

NMAP_MISSING_MESSAGE = (
    "Nmap was not found. The basic Python socket reachability check is still available."
)


def timestamp() -> str:
    return datetime.now().isoformat(timespec="seconds")


def check_tcp_port(ip: str, port: int = DATABASE_PORT, timeout: float = CONNECT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Test whether a TCP connection to the database port is accepted."""
    result: dict[str, Any] = {
        "source": "LIVE CHECK",
        "target_ip": (ip or "").strip(),
        "port": port,
        "protocol": "TCP",
        "reachable": False,
        "state": "NOT CHECKED",
        "timestamp": timestamp(),
        "detail": "",
        "return_code": None,
    }
    ok, message = validate_lab_target(result["target_ip"])
    if not ok:
        result["state"] = "INVALID TARGET"
        result["detail"] = message
        return result
    if port != DATABASE_PORT:
        result["state"] = "REFUSED"
        result["detail"] = "This prototype checks TCP/3306 only."
        return result

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    code: int | None = None
    try:
        sock.settimeout(timeout)
        code = sock.connect_ex((result["target_ip"], port))
    except socket.timeout:
        result["state"] = "UNREACHABLE"
        result["detail"] = (
            "The connection attempt timed out. The target may be offline, filtered, "
            "or not on this network. Recorded lab evidence is unchanged."
        )
        result["timestamp"] = timestamp()
        return result
    except OSError as exc:
        result["state"] = "ERROR"
        result["detail"] = (
            "The reachability check could not complete "
            f"({exc.__class__.__name__}). Recorded lab evidence is unchanged."
        )
        result["timestamp"] = timestamp()
        return result
    finally:
        sock.close()

    result["return_code"] = code
    result["timestamp"] = timestamp()
    if code == 0:
        result["reachable"] = True
        result["state"] = "REACHABLE"
        result["detail"] = (
            "A TCP connection to port 3306 was accepted. "
            "Reachable does not automatically mean vulnerable."
        )
    elif code in (10061, 111, 61):
        result["state"] = "PORT CLOSED"
        result["detail"] = "The host refused the TCP connection on port 3306 (connection refused)."
    elif code in (10060, 110, 10065, 113, 101):
        result["state"] = "UNREACHABLE"
        result["detail"] = (
            "The target did not accept a TCP connection on port 3306 before the timeout. "
            "Recorded lab evidence is unchanged."
        )
    else:
        result["state"] = "NOT REACHABLE"
        result["detail"] = (
            f"connect_ex returned code {code}. The port was not confirmed reachable. "
            "Recorded lab evidence is unchanged."
        )
    return result


def nmap_executable() -> str | None:
    """Return the Nmap path, or None when the optional tool is absent."""
    return shutil.which("nmap")


def nmap_status_message() -> str:
    if nmap_executable():
        return "Nmap is available for the two approved information checks."
    return NMAP_MISSING_MESSAGE


def service_version_command(ip: str) -> list[str]:
    """Approved service/version check. The IP is one argument, never a shell string."""
    return ["nmap", "-sV", "-p", "3306", ip.strip()]


def mysql_info_command(ip: str) -> list[str]:
    """Approved mysql-info check. The script name is fixed in code."""
    return ["nmap", "-p", "3306", "--script", "mysql-info", ip.strip()]


def command_is_approved(command: list[str], ip: str) -> bool:
    """True only for the two fixed Nmap argument lists."""
    return command in (service_version_command(ip), mysql_info_command(ip))


def format_command(command: list[str]) -> str:
    return " ".join(command)


def run_approved_nmap(command: list[str], ip: str, timeout: int = NMAP_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Run one approved Nmap command without a shell."""
    result: dict[str, Any] = {
        "source": "LIVE CHECK",
        "target_ip": ip.strip(),
        "command": format_command(command),
        "timestamp": timestamp(),
        "state": "NOT RUN",
        "stdout": "",
        "stderr": "",
        "return_code": None,
        "detail": "",
    }
    ok, message = validate_lab_target(ip)
    if not ok:
        result["state"] = "INVALID TARGET"
        result["detail"] = message
        return result
    if not command_is_approved(command, ip):
        result["state"] = "REFUSED"
        result["detail"] = "Refused: that command is not one of the two approved lab checks."
        return result

    resolved = nmap_executable()
    if not resolved:
        result["state"] = "TOOL MISSING"
        result["detail"] = NMAP_MISSING_MESSAGE
        return result

    argv = [resolved, *command[1:]]
    run_kwargs: dict[str, Any] = {
        "args": argv,
        "shell": False,
        "capture_output": True,
        "text": True,
        "timeout": timeout,
        "check": False,
    }
    if sys.platform == "win32":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        completed = subprocess.run(**run_kwargs)
    except subprocess.TimeoutExpired:
        result["state"] = "TIMEOUT"
        result["detail"] = (
            "Nmap did not finish before the timeout. No further command was started. "
            "The Python reachability check is still available."
        )
        result["timestamp"] = timestamp()
        return result
    except PermissionError:
        result["state"] = "PERMISSION"
        result["detail"] = (
            "Nmap could not be started because of a permission error. "
            "This dashboard will not re-run the command with raised privileges."
        )
        result["timestamp"] = timestamp()
        return result
    except OSError as exc:
        result["state"] = "ERROR"
        result["detail"] = f"Nmap could not be started ({exc.__class__.__name__})."
        result["timestamp"] = timestamp()
        return result

    stdout = completed.stdout or ""
    stderr = completed.stderr or ""
    result["stdout"] = stdout
    result["stderr"] = stderr
    result["return_code"] = completed.returncode
    result["timestamp"] = timestamp()
    result["command"] = format_command(command)
    result["resolved_program"] = resolved

    combined = f"{stdout}\n{stderr}".lower()
    if completed.returncode == 0:
        result["state"] = "COMPLETED"
        result["detail"] = "The approved Nmap check finished. Review the output below. This is a live check, separate from recorded lab evidence."
    elif "permission" in combined or "requires root" in combined or "access is denied" in combined:
        result["state"] = "PERMISSION"
        result["detail"] = (
            f"Nmap finished with exit code {completed.returncode} and reported a permission problem. "
            "This dashboard will not re-run the command with raised privileges. "
            "Captured output is shown below."
        )
    else:
        result["state"] = "COMPLETED WITH WARNINGS"
        result["detail"] = (
            f"Nmap finished with exit code {completed.returncode}. "
            "Review stdout and stderr. A non-zero exit does not by itself prove a vulnerability."
        )
    return result
