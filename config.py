"""Recorded lab profile, safety rules, and file locations.

Students can read this module in a viva and point to the recorded
22 November 2026 lab values. Live checks must never invent findings.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
REPORTS_DIR = BASE_DIR / "reports"
ASSETS_DIR = BASE_DIR / "assets"

PROFILE_PATH = DATA_DIR / "demo_profile.json"
FINDINGS_PATH = DATA_DIR / "findings.json"
EVIDENCE_PATH = DATA_DIR / "evidence.json"
ACTIVITY_PATH = DATA_DIR / "activity_log.json"

# The live service check is fixed to the database port observed in the lab.
DATABASE_PORT = 3306
RECORDED_TARGET_IP = "192.168.227.128"
RECORDED_TESTER_IP = "192.168.227.130"

WINDOW_TITLE = (
    "Database Security Assessment Dashboard — "
    "Group 10 | Ethical Hacking & Penetration Testing"
)

DEMO_BANNER = "DEMO MODE  ·  RECORDED LAB EVIDENCE – NOT A CURRENT LIVE SCAN"
RECORDED_BANNER = "RECORDED LAB EVIDENCE – NOT A CURRENT LIVE SCAN"
OVERALL_ASSESSMENT = (
    "Overall assessment: Significant security weaknesses were identified "
    "in this intentionally vulnerable training database configuration."
)
COMPROMISE_STATEMENT = (
    "This assessment records configuration weaknesses on an intentionally "
    "vulnerable training system. It does not report that the machine was compromised."
)
AFTER_DISCLAIMER = (
    "The AFTER side is a RECOMMENDED SECURE CONFIGURATION. "
    "These changes are not claimed to have been applied unless remediation "
    "evidence is recorded by the team."
)
REACHABLE_NOTE = "Reachable does not automatically mean vulnerable."
PASSWORD_CAVEAT = (
    "Empty password fields were observed. This is not a claim that every "
    "account has a usable blank password. Further authentication behaviour "
    "should be verified separately."
)
WILDCARD_EXPLANATION = (
    "% = wildcard host matching. A wildcard database account may accept "
    "connections from multiple hosts depending on network reachability and "
    "MySQL account matching."
)
MYSQL_INFO_NOTE = (
    "The mysql-info NSE script collects MySQL service/handshake information. "
    "It is an information-gathering check, not exploitation."
)
BIND_EXPLANATION = (
    "0.0.0.0 means the service is listening on all local IPv4 interfaces."
)
BIND_LIMITATION = (
    "This does not automatically mean Internet exposure. Actual reachability "
    "also depends on routing, firewall rules, network segmentation, and host configuration."
)
GUEST_EXPLANATION = (
    "A low-trust guest account should follow least privilege and should not "
    "normally have global administrative privileges."
)
SKIP_SSL_WARNING = (
    "--skip-ssl was used only to connect to the intentionally vulnerable "
    "legacy lab server. It is NOT a production security recommendation."
)
TLS_LIMITATION = "This observation is not a complete TLS security assessment."
AUTH_STATEMENT = "I confirm this target is part of my authorised isolated lab."

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
EVIDENCE_TYPES = ("LIVE CHECK", "IMPORTED EVIDENCE", "MANUAL OBSERVATION")

# Colours chosen for a classroom projector: dark navy, cyan accent, clear severity.
COLOR_BG = "#0B1220"
COLOR_SIDEBAR = "#07101C"
COLOR_HEADER = "#0E1728"
COLOR_CARD = "#121C2E"
COLOR_CARD_2 = "#17263C"
COLOR_BORDER = "#1E3A5F"
COLOR_ACCENT = "#22D3EE"
COLOR_ACCENT_DARK = "#0E7490"
COLOR_TEXT = "#E8EEF7"
COLOR_MUTED = "#94A3B8"
COLOR_GREEN = "#4ADE80"
COLOR_ORANGE = "#FB923C"
COLOR_YELLOW = "#FBBF24"
COLOR_RED = "#FB7185"
COLOR_CRITICAL = "#F43F5E"
COLOR_INPUT = "#0A1524"
COLOR_NAV_ACTIVE = "#123044"
COLOR_MANUAL = "#C4B5FD"

FONT_FAMILY = "Segoe UI"
FONT_MONO = "Consolas"

WORKFLOW_STEPS = [
    "Target",
    "Discover",
    "Identify Version",
    "Check Reachability",
    "Review Accounts",
    "Review Privileges",
    "Review Configuration",
    "Validate Safely",
    "Analyse Risk",
    "Recommend Fixes",
]

ALLOWED_ACTIONS = [
    "Service discovery",
    "Version identification",
    "Read-only configuration review",
    "Account and privilege inspection",
    "Remote-connectivity validation",
    "Dummy-data inspection",
]

PROHIBITED_ACTIONS = [
    "Brute force",
    "Password guessing",
    "Destructive SQL",
    "Data deletion or modification",
    "Denial of service",
    "Persistence",
    "Testing outside the approved lab",
]

NAV_ITEMS = [
    ("dashboard", "Dashboard"),
    ("target", "Target & Scope"),
    ("service", "Service Discovery"),
    ("accounts", "Account Audit"),
    ("privileges", "Privilege Audit"),
    ("configuration", "Configuration Audit"),
    ("validation", "Safe Validation"),
    ("risk", "Risk Dashboard"),
    ("remediation", "Remediation"),
    ("evidence", "Evidence Register"),
    ("report", "Generate Report"),
]

TEAM = [
    {
        "name": "Sambhav",
        "roll": "590013895",
        "contribution": "Scope, lab setup, target identification and reconnaissance",
    },
    {
        "name": "Ayush Singh Kanyal",
        "roll": "590014626",
        "contribution": "Database exposure testing, Nmap/MySQL service discovery and version analysis",
    },
    {
        "name": "Palak Sachdeva",
        "roll": "590012482",
        "contribution": "Database users, authentication and privilege assessment",
    },
    {
        "name": "Aahna",
        "roll": "590014560",
        "contribution": "Remote-access/configuration review and safe dummy-data validation",
    },
    {
        "name": "Hitesh Kumar Rathee",
        "roll": "590016748",
        "contribution": "Risk analysis, remediation, evidence organisation and final documentation",
    },
]

PRIVILEGE_PARTS = [
    ("ALL PRIVILEGES", "Very broad database privileges."),
    ("*.*", "Across all databases and objects in this grant scope."),
    ("guest@%", "Guest account with wildcard host matching."),
    ("root@%", "Administrative account with wildcard host matching."),
    (
        "WITH GRANT OPTION",
        "The account can grant privileges onward according to MySQL privilege rules.",
    ),
]

RISK_RULES = [
    {
        "id": "R1",
        "rule": "guest account + ALL PRIVILEGES + GRANT OPTION + wildcard host",
        "severity": "CRITICAL",
        "finding": "F-01",
    },
    {
        "id": "R2",
        "rule": "Database account host is the wildcard %",
        "severity": "HIGH",
        "finding": "F-02",
    },
    {
        "id": "R3",
        "rule": "LENGTH(Password) = 0 observed for an account",
        "severity": "HIGH",
        "finding": "F-03",
        "note": "Does not by itself prove that a blank password login works.",
    },
    {
        "id": "R4",
        "rule": "MySQL service reachable on TCP/3306",
        "severity": "HIGH",
        "finding": "F-04",
        "note": "Reachable does not automatically mean vulnerable.",
    },
    {
        "id": "R5",
        "rule": "MySQL bind address or listener is 0.0.0.0",
        "severity": "HIGH",
        "finding": "F-05",
        "note": "Does not automatically mean Internet exposure.",
    },
    {
        "id": "R6",
        "rule": "Legacy TLS/client compatibility error observed",
        "severity": "MEDIUM",
        "finding": "F-06",
        "note": "Not a complete TLS assessment. --skip-ssl is not a production recommendation.",
    },
]

LIMITATIONS = [
    "Recorded results come from the authorised lab session on 22 November 2026. They are not a live scan unless a row is labelled LIVE CHECK.",
    "A reachable TCP port is not, by itself, a vulnerability.",
    "An empty password field is not, by itself, proof of a usable blank password. Authentication behaviour has to be verified separately.",
    "bind-address 0.0.0.0 means all local IPv4 interfaces. Routing, firewall rules, segmentation, and host configuration still decide who can connect.",
    "The TLS note is a client compatibility observation. It is not a complete TLS security assessment.",
    "--skip-ssl was a legacy lab compatibility option. It is not a production recommendation.",
    "The risk engine is a transparent rule list for the six recorded findings. It is not an AI model and it does not calculate CVSS scores.",
    "The recommended configuration is a target state. It is not claimed to have been applied on the server.",
    "This prototype does not log in to MySQL, change data, guess passwords, or run exploits.",
]


def default_profile() -> dict[str, Any]:
    """Approved lab demo profile. These values are labels, not a scan result."""
    return {
        "label": "Approved Lab Demo Profile",
        "project": "Database Server Exposure and Configuration Assessment",
        "course": "Ethical Hacking and Penetration Testing",
        "program": "B.Tech CSE (Cyber Security & Forensics), Semester V",
        "group": "Group 10",
        "faculty": "Rahul Kumar",
        "target_name": "Metasploitable 2",
        "target_ip": RECORDED_TARGET_IP,
        "testing_machine": "Kali Linux",
        "tester_ip": RECORDED_TESTER_IP,
        "testing_date": "22 November 2026",
        "database": "MySQL",
        "port": DATABASE_PORT,
        "status": "Approved Isolated Lab",
        "recorded_version": "MySQL 5.0.51a-3ubuntu5",
    }


def default_findings_store() -> dict[str, Any]:
    """Six evidence-backed findings only. Do not add fabricated findings."""
    return {
        "overall": OVERALL_ASSESSMENT,
        "compromise_statement": COMPROMISE_STATEMENT,
        "findings": [
            {
                "id": "F-01",
                "title": "Guest account has global privileges and GRANT OPTION",
                "affected": "guest@% on MySQL (Metasploitable 2, 192.168.227.128)",
                "severity": "CRITICAL",
                "evidence": "GRANT ALL PRIVILEGES ON *.* TO 'guest'@'%' WITH GRANT OPTION",
                "description": (
                    "The recorded privilege review shows the guest account with "
                    "ALL PRIVILEGES on *.*, WITH GRANT OPTION, and wildcard host matching."
                ),
                "impact": GUEST_EXPLANATION
                + " If that account can authenticate, the grant allows broad "
                "database administration and onward grant delegation under MySQL privilege rules.",
                "recommendation": (
                    "Remove excessive guest privileges. Apply least privilege. "
                    "Do not leave GRANT OPTION on a guest account."
                ),
                "verification": "Recorded privilege review, evidence E-07.",
                "source": "IMPORTED EVIDENCE",
            },
            {
                "id": "F-02",
                "title": "Wildcard remote database accounts",
                "affected": "root@% and guest@% on MySQL (192.168.227.128)",
                "severity": "HIGH",
                "evidence": "Observed wildcard entries: root@% and guest@%.",
                "description": WILDCARD_EXPLANATION,
                "impact": (
                    "The recorded account definitions do not limit those accounts "
                    "to a single trusted host."
                ),
                "recommendation": "Remove or restrict unnecessary wildcard-host accounts.",
                "verification": "Recorded user and host review, evidence E-06. CURRENT_USER() observation, evidence E-10.",
                "source": "IMPORTED EVIDENCE",
            },
            {
                "id": "F-03",
                "title": "Empty password fields observed",
                "affected": "Observed accounts debian-sys-maint, root, and guest",
                "severity": "HIGH",
                "evidence": "LENGTH(Password) = 0 for the observed accounts.",
                "description": PASSWORD_CAVEAT,
                "impact": (
                    "Empty password fields are a weak authentication signal. "
                    "Login behaviour still has to be verified separately."
                ),
                "recommendation": (
                    "Verify authentication requirements and configure strong unique credentials."
                ),
                "verification": "Recorded password-field observation, evidence E-08. This prototype does not guess passwords.",
                "source": "IMPORTED EVIDENCE",
            },
            {
                "id": "F-04",
                "title": "MySQL reachable remotely on TCP/3306",
                "affected": "MySQL on 192.168.227.128, TCP/3306",
                "severity": "HIGH",
                "evidence": "Recorded service discovery: 3306/tcp open, service MySQL.",
                "description": (
                    "During the recorded lab session the database port was open and "
                    "the service was identified as MySQL. A live reachability check "
                    "in this application is stored separately and does not replace this record."
                ),
                "impact": (
                    "A client that can route to the host can attempt a database connection. "
                    + REACHABLE_NOTE
                ),
                "recommendation": "Restrict TCP/3306 using firewall rules and network segmentation.",
                "verification": "Recorded service evidence E-03 and version evidence E-05. Optional live TCP or approved Nmap check.",
                "source": "IMPORTED EVIDENCE",
            },
            {
                "id": "F-05",
                "title": "MySQL bound to 0.0.0.0",
                "affected": "MySQL listener on Metasploitable 2",
                "severity": "HIGH",
                "evidence": "Listener 0.0.0.0:3306. Configuration bind-address = 0.0.0.0.",
                "description": f"{BIND_EXPLANATION} {BIND_LIMITATION}",
                "impact": "The recorded listener is not limited to one trusted interface. This is broad database network exposure.",
                "recommendation": (
                    "Bind MySQL only to the trusted interface or address required by the "
                    "application, and restrict network access with firewall rules."
                ),
                "verification": "Recorded listener evidence E-14 and bind-address evidence E-15.",
                "source": "IMPORTED EVIDENCE",
            },
            {
                "id": "F-06",
                "title": "Legacy TLS/client compatibility issue observed",
                "affected": "MySQL client session from 192.168.227.130 to 192.168.227.128",
                "severity": "MEDIUM",
                "evidence": "ERROR 2026 (HY000): TLS/SSL error: wrong version number. Recorded lab compatibility option: --skip-ssl.",
                "description": (
                    "A legacy TLS/client compatibility issue was observed. "
                    f"{TLS_LIMITATION} {SKIP_SSL_WARNING}"
                ),
                "impact": (
                    "The recorded client session did not establish a supported encrypted "
                    "database connection before the compatibility option was used."
                ),
                "recommendation": (
                    "Upgrade the legacy database server and configure supported encrypted database connections."
                ),
                "verification": "Recorded remote-session notes, evidence E-09.",
                "source": "IMPORTED EVIDENCE",
            },
        ],
        "remediation": [
            {
                "order": 1,
                "title": "Remove excessive guest privileges.",
                "current": "guest@%  ·  ALL PRIVILEGES  ·  WITH GRANT OPTION",
                "recommended": "Restricted service account  ·  Minimum required permissions  ·  Trusted host only",
            },
            {
                "order": 2,
                "title": "Apply least privilege.",
                "current": "Global privileges on *.* for a guest account",
                "recommended": "Only the permissions required by the application role",
            },
            {
                "order": 3,
                "title": "Remove or restrict unnecessary wildcard-host accounts.",
                "current": "root@% and guest@%",
                "recommended": "Accounts limited to trusted host addresses",
            },
            {
                "order": 4,
                "title": "Verify authentication requirements and configure strong unique credentials.",
                "current": "Empty password fields observed",
                "recommended": "Strong unique authentication, verified separately",
            },
            {
                "order": 5,
                "title": "Restrict TCP/3306 using firewall rules and network segmentation.",
                "current": "TCP/3306 broadly reachable in the recorded lab",
                "recommended": "Restricted network access to the database port",
            },
            {
                "order": 6,
                "title": "Bind MySQL only to required trusted interfaces.",
                "current": "bind-address = 0.0.0.0 and listener 0.0.0.0:3306",
                "recommended": "Trusted bind interface only",
            },
            {
                "order": 7,
                "title": "Upgrade the legacy MySQL database.",
                "current": "Recorded version MySQL 5.0.51a-3ubuntu5",
                "recommended": "A supported database server release",
            },
            {
                "order": 8,
                "title": "Configure supported encrypted database connections.",
                "current": "Legacy TLS/client compatibility issue; --skip-ssl used only in the lab",
                "recommended": "Supported encrypted connections",
            },
            {
                "order": 9,
                "title": "Review and monitor privileged accounts.",
                "current": "Global grants recorded for root@% and guest@%",
                "recommended": "Known administrative accounts with ongoing review",
            },
            {
                "order": 10,
                "title": "Re-test after remediation.",
                "current": "Assessment of the recorded vulnerable training configuration",
                "recommended": "A new authorised check after changes, with fresh evidence",
            },
        ],
        "before": [
            "TCP/3306 broadly reachable",
            "bind-address = 0.0.0.0",
            "guest@%",
            "ALL PRIVILEGES",
            "GRANT OPTION",
            "empty password fields observed",
            "legacy TLS compatibility issue",
        ],
        "after": [
            "Restricted network access",
            "Trusted bind interface",
            "Restricted account hosts",
            "Least privilege",
            "No unnecessary grant delegation",
            "Strong unique authentication",
            "Supported encrypted connections",
        ],
    }


def default_evidence_store() -> dict[str, Any]:
    """Imported lab observations. None of these rows are live scan output."""
    session = "22 November 2026 (recorded lab session)"
    target = RECORDED_TARGET_IP
    return {
        "service_recorded": {
            "port": "3306/tcp",
            "state": "OPEN",
            "service": "MySQL",
            "version": "MySQL 5.0.51a-3ubuntu5",
            "source_label": RECORDED_BANNER,
            "evidence_type": "IMPORTED EVIDENCE",
        },
        "accounts": [
            {
                "username": "debian-sys-maint",
                "host": "Not recorded as %",
                "password_observation": "Empty password field observed",
                "risk": "HIGH",
                "source": "IMPORTED EVIDENCE",
                "note": "LENGTH(Password) = 0 was observed. Host was not recorded as the wildcard %.",
            },
            {
                "username": "root",
                "host": "%",
                "password_observation": "Empty password field observed",
                "risk": "HIGH",
                "source": "IMPORTED EVIDENCE",
                "note": "Wildcard host root@% with an empty password field observed.",
            },
            {
                "username": "guest",
                "host": "%",
                "password_observation": "Empty password field observed",
                "risk": "HIGH",
                "source": "IMPORTED EVIDENCE",
                "note": "Wildcard host guest@% with an empty password field observed.",
            },
        ],
        "privileges": [
            {
                "account": "root@%",
                "statement": "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION",
                "severity_label": "HIGH",
                "related_finding": "F-02",
                "analysis": (
                    "Root is an administrative account. The recorded issue for this "
                    "grant is the wildcard host, together with the empty password field "
                    "observation in F-03. This row does not add a new finding."
                ),
            },
            {
                "account": "guest@%",
                "statement": "GRANT ALL PRIVILEGES ON *.* TO 'guest'@'%' WITH GRANT OPTION",
                "severity_label": "CRITICAL",
                "related_finding": "F-01",
                "analysis": GUEST_EXPLANATION,
            },
        ],
        "configuration": {
            "listener": "0.0.0.0:3306",
            "bind_address": "bind-address = 0.0.0.0",
            "risk": "Broad database network exposure.",
            "recommended": (
                "Bind only to the trusted interface or address required by the "
                "application and restrict network access with firewall rules."
            ),
            "evidence_type": "IMPORTED EVIDENCE",
        },
        "validation": {
            "label": "READ-ONLY VALIDATION",
            "evidence_type": "IMPORTED EVIDENCE",
            "remote_client": "Kali Linux",
            "remote_client_ip": RECORDED_TESTER_IP,
            "target_ip": RECORDED_TARGET_IP,
            "account": "guest",
            "user_function": "guest@192.168.227.130",
            "current_user_function": "guest@%",
            "user_explanation": "USER() identifies the client/session identity.",
            "current_user_explanation": (
                "CURRENT_USER() identifies the MySQL account used for privilege evaluation."
            ),
            "databases": [
                "information_schema",
                "dvwa",
                "metasploit",
                "mysql",
                "owasp10",
                "tikiwiki",
                "tikiwiki195",
            ],
            "dvwa_tables": ["guestbook", "users"],
            "query": "SELECT comment_id, name, comment\nFROM guestbook\nLIMIT 3;",
            "query_result": "A dummy/test guestbook record was observed.",
            "not_performed": ["NO INSERT", "NO UPDATE", "NO DELETE", "NO DROP", "NO ALTER"],
        },
        "tls": {
            "evidence_type": "IMPORTED EVIDENCE",
            "summary": "Legacy TLS/client compatibility issue observed.",
            "error": "ERROR 2026 (HY000): TLS/SSL error: wrong version number",
            "compatibility_option": "--skip-ssl",
            "warning": SKIP_SSL_WARNING,
            "recommendation": (
                "Upgrade the legacy database server and configure supported "
                "encrypted database connections."
            ),
            "limit": TLS_LIMITATION,
        },
        "register": [
            _evidence_row("E-01", session, "MANUAL OBSERVATION", target, "Target IP confirmation", "Metasploitable 2 at 192.168.227.128 confirmed for the approved lab.", "—"),
            _evidence_row("E-02", session, "MANUAL OBSERVATION", RECORDED_TESTER_IP, "Kali IP confirmation", "Testing machine Kali Linux at 192.168.227.130.", "—"),
            _evidence_row("E-03", session, "IMPORTED EVIDENCE", target, "Nmap MySQL service discovery", "3306/tcp open, service MySQL.", "F-04"),
            _evidence_row(
                "E-04",
                session,
                "IMPORTED EVIDENCE",
                target,
                "mysql-info result",
                "No separate mysql-info transcript was included in the recorded project notes. Save an approved live mysql-info check here if it is run. Version identification for this assessment is E-05.",
                "F-04",
            ),
            _evidence_row("E-05", session, "IMPORTED EVIDENCE", target, "MySQL version confirmation", "MySQL 5.0.51a-3ubuntu5.", "F-04"),
            _evidence_row("E-06", session, "IMPORTED EVIDENCE", target, "Database user/host review", "Accounts observed: debian-sys-maint, root, guest. Wildcard entries: root@% and guest@%.", "F-02"),
            _evidence_row(
                "E-07",
                session,
                "IMPORTED EVIDENCE",
                target,
                "Root/guest privilege review",
                "GRANT ALL PRIVILEGES ON *.* TO 'root'@'%' WITH GRANT OPTION. GRANT ALL PRIVILEGES ON *.* TO 'guest'@'%' WITH GRANT OPTION.",
                "F-01",
            ),
            _evidence_row(
                "E-08",
                session,
                "IMPORTED EVIDENCE",
                target,
                "Password field length observation",
                "LENGTH(Password) = 0 for the observed accounts. Empty password fields observed. This is not a claim of a usable blank password.",
                "F-03",
            ),
            _evidence_row(
                "E-09",
                session,
                "IMPORTED EVIDENCE",
                target,
                "Remote guest login",
                "Remote client Kali Linux 192.168.227.130 to 192.168.227.128 as guest. Same session recorded ERROR 2026 (HY000): TLS/SSL error: wrong version number. Compatibility option recorded: --skip-ssl.",
                "F-06",
            ),
            _evidence_row("E-10", session, "IMPORTED EVIDENCE", target, "USER()/CURRENT_USER()", "USER() = guest@192.168.227.130. CURRENT_USER() = guest@%.", "F-02"),
            _evidence_row(
                "E-11",
                session,
                "IMPORTED EVIDENCE",
                target,
                "SHOW DATABASES",
                "information_schema, dvwa, metasploit, mysql, owasp10, tikiwiki, tikiwiki195.",
                "—",
            ),
            _evidence_row("E-12", session, "IMPORTED EVIDENCE", target, "DVWA tables", "guestbook, users.", "—"),
            _evidence_row(
                "E-13",
                session,
                "IMPORTED EVIDENCE",
                target,
                "Read-only dummy record",
                "SELECT comment_id, name, comment FROM guestbook LIMIT 3; A dummy/test guestbook record was observed.",
                "—",
            ),
            _evidence_row("E-14", session, "IMPORTED EVIDENCE", target, "netstat listener", "Listener 0.0.0.0:3306.", "F-05"),
            _evidence_row("E-15", session, "IMPORTED EVIDENCE", target, "bind-address configuration", "bind-address = 0.0.0.0.", "F-05"),
        ],
    }


def _evidence_row(
    evidence_id: str,
    when: str,
    evidence_type: str,
    target: str,
    check: str,
    summary: str,
    linked: str,
) -> dict[str, str]:
    return {
        "id": evidence_id,
        "datetime": when,
        "source": "Recorded lab session on 22 November 2026",
        "target": target,
        "check": check,
        "result": summary,
        "linked_finding": linked,
        "evidence_type": evidence_type,
        "screenshot": "",
    }


def ensure_directories() -> None:
    """Create data, reports, and assets folders if they are missing."""
    for folder in (DATA_DIR, REPORTS_DIR, ASSETS_DIR):
        folder.mkdir(parents=True, exist_ok=True)


def write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def ensure_default_files() -> list[str]:
    """Write the recorded lab files on first run. Return any warning messages."""
    ensure_directories()
    warnings: list[str] = []
    defaults = {
        PROFILE_PATH: default_profile(),
        FINDINGS_PATH: default_findings_store(),
        EVIDENCE_PATH: default_evidence_store(),
    }
    for path, payload in defaults.items():
        if not path.exists():
            try:
                write_json(path, payload)
            except OSError:
                warnings.append(f"Could not create {path.name}. Built-in recorded data will be used.")
    if not ACTIVITY_PATH.exists():
        try:
            write_json(ACTIVITY_PATH, [])
        except OSError:
            warnings.append("Could not create the activity log file.")
    return warnings
