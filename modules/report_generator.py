"""Local TXT, HTML, and CSV assessment reports.

Reports quote the stores loaded by the dashboard. A live check appears only
when this session actually ran one.
"""

from __future__ import annotations

import csv
import html
from datetime import datetime
from pathlib import Path
from typing import Any

from config import (
    AFTER_DISCLAIMER,
    ALLOWED_ACTIONS,
    AUTH_STATEMENT,
    LIMITATIONS,
    PROHIBITED_ACTIONS,
    RECORDED_BANNER,
    RECORDED_TARGET_IP,
    TEAM,
    WORKFLOW_STEPS,
)
from modules.risk_engine import count_by_severity, rules, sort_findings, summary_line


def generation_stamp() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def report_paths(folder: Path, stamp: str | None = None) -> dict[str, Path]:
    token = stamp or datetime.now().strftime("%Y%m%d_%H%M%S")
    folder.mkdir(parents=True, exist_ok=True)
    return {
        "txt": folder / f"assessment_report_{token}.txt",
        "html": folder / f"assessment_report_{token}.html",
        "findings_csv": folder / f"findings_{token}.csv",
        "evidence_csv": folder / f"evidence_{token}.csv",
    }


def build_text_report(context: dict[str, Any]) -> str:
    profile = context["profile"]
    findings = sort_findings(context["findings"])
    lines: list[str] = []
    add = lines.append

    add("DATABASE SECURITY ASSESSMENT REPORT")
    add("Database Server Exposure and Configuration Assessment")
    add("=" * 72)
    add(f"Generated: {context['generated_at']} (local time)")
    add(f"Demo mode at generation: {'yes' if context['demo_mode'] else 'no'}")
    add("")
    add("1. PROJECT INFORMATION")
    add(f"Project: {profile.get('project', '')}")
    add(f"Course: {profile.get('course', '')}")
    add(f"Program: {profile.get('program', '')}")
    add(f"Group: {profile.get('group', '')}")
    add(f"Faculty: {profile.get('faculty', '')}")
    add(f"Profile label: {profile.get('label', '')}")
    add("Team:")
    for member in TEAM:
        add(f"  - {member['name']} ({member['roll']})")
    add("")
    add("2. SCOPE")
    add("Allowed:")
    for item in ALLOWED_ACTIONS:
        add(f"  - {item}")
    add("Prohibited:")
    for item in PROHIBITED_ACTIONS:
        add(f"  - {item}")
    if context.get("scope_confirmed"):
        add(f"Operator confirmation recorded for this session: \"{AUTH_STATEMENT}\"")
    else:
        add("Live-check authorisation was not confirmed in this application session.")
    add("Live checks, when authorised, are limited to TCP/3306, nmap -sV -p 3306,")
    add("and nmap -p 3306 --script mysql-info. The shell is not used.")
    add("")
    add("3. TARGET INFORMATION")
    add(f"Target name: {profile.get('target_name', '')}")
    add(f"Target IP: {profile.get('target_ip', '')}")
    add(f"Testing machine: {profile.get('testing_machine', '')}")
    add(f"Tester IP: {profile.get('tester_ip', '')}")
    add(f"Testing date: {profile.get('testing_date', '')}")
    add(f"Database: {profile.get('database', '')}")
    add(f"Recorded status: {profile.get('status', '')}")
    if str(profile.get("target_ip", "")).strip() != RECORDED_TARGET_IP:
        add(
            "Note: the profile IP differs from the recorded lab address "
            f"{RECORDED_TARGET_IP}. Findings below remain the 22 November 2026 "
            "recorded results unless a row is marked LIVE CHECK."
        )
    add("")
    add("4. METHODOLOGY")
    add("Workflow:")
    for index, step in enumerate(WORKFLOW_STEPS, start=1):
        add(f"  {index}. {step}")
    add("Each result is labelled LIVE CHECK, IMPORTED EVIDENCE, or MANUAL OBSERVATION.")
    add("The risk summary uses fixed project rules. It is not an AI score and not CVSS.")
    add("Session activity:")
    activity = context.get("activity") or []
    if not activity:
        add("  - No activity entries were stored.")
    else:
        for entry in activity[-30:]:
            add(f"  - {entry.get('timestamp', '')} | {entry.get('action', '')} | {entry.get('detail', '')}")
    add("")
    add("5. SERVICE DISCOVERY")
    live_results = context.get("live_results") or []
    if not live_results:
        add("No live check was run in this application session.")
    else:
        add("LIVE CHECK results from this session:")
        for item in live_results:
            add(f"  - {item.get('timestamp', '')} | {item.get('kind', '')} | {item.get('state', '')}")
            add(f"    {item.get('detail', '')}")
            if item.get("command"):
                add(f"    Command: {item['command']}")
            output = (item.get("output") or "").strip()
            if output:
                add("    Output:")
                for output_line in output.splitlines():
                    add(f"      {output_line}")
    service = context["service_recorded"]
    add(RECORDED_BANNER)
    add(f"  Port: {service.get('port', '')}")
    add(f"  State: {service.get('state', '')}")
    add(f"  Service: {service.get('service', '')}")
    add(f"  Version: {service.get('version', '')}")
    add("  Source: IMPORTED EVIDENCE")
    add("  Reachable does not automatically mean vulnerable.")
    add("")
    add("6. ACCOUNT REVIEW")
    add(context["wildcard_explanation"])
    add(context["password_caveat"])
    for account in context["accounts"]:
        add(
            f"  - {account.get('username', '')} | host {account.get('host', '')} | "
            f"{account.get('password_observation', '')} | risk {account.get('risk', '')} | "
            f"{account.get('source', '')}"
        )
    add("")
    add("7. PRIVILEGE REVIEW")
    for grant in context["privileges"]:
        add(f"  Account: {grant.get('account', '')}")
        add(f"  Severity label: {grant.get('severity_label', '')} (related finding {grant.get('related_finding', '')})")
        add(f"  {grant.get('statement', '')}")
        add(f"  {grant.get('analysis', '')}")
    add("Grant terms:")
    for term, meaning in context["privilege_parts"]:
        add(f"  - {term} = {meaning}")
    add("")
    add("8. CONFIGURATION REVIEW")
    configuration = context["configuration"]
    add(f"Listener: {configuration.get('listener', '')}")
    add(f"Configuration: {configuration.get('bind_address', '')}")
    add(configuration.get("bind_explanation", ""))
    add(configuration.get("bind_limitation", ""))
    add(f"Risk: {configuration.get('risk', '')}")
    add(f"Recommended state: {configuration.get('recommended', '')}")
    add("Source: IMPORTED EVIDENCE")
    add("")
    add("9. SAFE VALIDATION")
    validation = context["validation"]
    add(validation.get("label", "READ-ONLY VALIDATION"))
    add(f"Remote client: {validation.get('remote_client', '')} {validation.get('remote_client_ip', '')}")
    add(f"Target: {validation.get('target_ip', '')}")
    add(f"Account: {validation.get('account', '')}")
    add(f"USER(): {validation.get('user_function', '')}")
    add(f"  {validation.get('user_explanation', '')}")
    add(f"CURRENT_USER(): {validation.get('current_user_function', '')}")
    add(f"  {validation.get('current_user_explanation', '')}")
    add("Databases observed: " + ", ".join(validation.get("databases", [])))
    add("DVWA tables observed: " + ", ".join(validation.get("dvwa_tables", [])))
    add("Recorded safe query:")
    add(validation.get("query", ""))
    add(validation.get("query_result", ""))
    add("Actions not performed: " + ", ".join(validation.get("not_performed", [])))
    tls = context["tls"]
    add("TLS observation (not a complete TLS assessment):")
    add(f"  {tls.get('summary', '')}")
    add(f"  {tls.get('error', '')}")
    add(f"  Recorded lab compatibility option: {tls.get('compatibility_option', '')}")
    add(f"  {tls.get('warning', '')}")
    add(f"  {tls.get('recommendation', '')}")
    add("Source: IMPORTED EVIDENCE")
    add("")
    add("10. FINDINGS")
    for finding in findings:
        add(f"{finding.get('id', '')} | {finding.get('severity', '')} | {finding.get('title', '')}")
        add(f"  Affected: {finding.get('affected', '')}")
        add(f"  Source: {finding.get('source', '')}")
        add(f"  Evidence: {finding.get('evidence', '')}")
        add(f"  Description: {finding.get('description', '')}")
        add(f"  Impact: {finding.get('impact', '')}")
        add(f"  Recommendation: {finding.get('recommendation', '')}")
        add(f"  Verification: {finding.get('verification', '')}")
    add("")
    add("11. RISK PRIORITISATION")
    add(summary_line(findings))
    add(context["overall"])
    add(context["compromise_statement"])
    add("Rules:")
    for rule in rules():
        note = f" Note: {rule['note']}" if rule.get("note") else ""
        add(f"  - {rule['id']} {rule['rule']} -> {rule['severity']} ({rule['finding']}).{note}")
    add("")
    add("12. REMEDIATION")
    add("Priority order:")
    for item in context["remediation"]:
        add(f"  {item.get('order', '')}. {item.get('title', '')}")
        add(f"     Current state: {item.get('current', '')}")
        add(f"     Recommended state: {item.get('recommended', '')}")
    add("BEFORE / OBSERVED")
    for item in context["before"]:
        add(f"  - {item}")
    add("AFTER / RECOMMENDED")
    for item in context["after"]:
        add(f"  - {item}")
    add(AFTER_DISCLAIMER)
    add("")
    add("13. LIMITATIONS")
    for item in LIMITATIONS:
        add(f"  - {item}")
    add("")
    add("14. EVIDENCE REGISTER")
    for row in context["evidence"]:
        add(
            f"{row.get('id', '')} | {row.get('datetime', '')} | {row.get('evidence_type', '')} | "
            f"{row.get('check', '')} | linked {row.get('linked_finding', '')}"
        )
        add(f"  Target: {row.get('target', '')} | Source: {row.get('source', '')}")
        add(f"  Result: {row.get('result', '')}")
        if row.get("screenshot"):
            add(f"  Screenshot path (not modified): {row.get('screenshot', '')}")
    add("")
    add("15. TEAM CONTRIBUTION")
    for member in TEAM:
        add(f"  - {member['name']} – {member['roll']}")
        add(f"    {member['contribution']}")
    add("")
    add("End of report.")
    return "\n".join(lines) + "\n"


def build_html_report(context: dict[str, Any]) -> str:
    """Light, printable HTML. Values are escaped."""
    profile = context["profile"]
    findings = sort_findings(context["findings"])
    counts = count_by_severity(findings)

    def esc(value: Any) -> str:
        return html.escape("" if value is None else str(value))

    def paragraph(text: str) -> str:
        return f"<p>{esc(text)}</p>"

    finding_rows = []
    for finding in findings:
        severity = esc(finding.get("severity", ""))
        finding_rows.append(
            "<tr>"
            f"<td>{esc(finding.get('id'))}</td>"
            f"<td>{esc(finding.get('title'))}</td>"
            f"<td><span class='badge {severity.lower()}'>{severity}</span></td>"
            f"<td>{esc(finding.get('affected'))}</td>"
            f"<td>{esc(finding.get('source'))}</td>"
            "</tr>"
            "<tr class='detail'><td colspan='5'>"
            f"<strong>Evidence.</strong> {esc(finding.get('evidence'))}<br>"
            f"<strong>Description.</strong> {esc(finding.get('description'))}<br>"
            f"<strong>Impact.</strong> {esc(finding.get('impact'))}<br>"
            f"<strong>Recommendation.</strong> {esc(finding.get('recommendation'))}<br>"
            f"<strong>Verification.</strong> {esc(finding.get('verification'))}"
            "</td></tr>"
        )

    evidence_rows = []
    for row in context["evidence"]:
        evidence_rows.append(
            "<tr>"
            f"<td>{esc(row.get('id'))}</td>"
            f"<td>{esc(row.get('datetime'))}</td>"
            f"<td>{esc(row.get('evidence_type'))}</td>"
            f"<td>{esc(row.get('target'))}</td>"
            f"<td>{esc(row.get('check'))}</td>"
            f"<td>{esc(row.get('result'))}</td>"
            f"<td>{esc(row.get('linked_finding'))}</td>"
            f"<td>{esc(row.get('screenshot'))}</td>"
            "</tr>"
        )

    live_block = "<p>No live check was run in this application session.</p>"
    if context.get("live_results"):
        parts = ["<h3>Live checks from this session</h3>"]
        for item in context["live_results"]:
            parts.append(
                "<pre>"
                + esc(
                    "\n".join(
                        [
                            f"Source: LIVE CHECK",
                            f"Time: {item.get('timestamp', '')}",
                            f"Check: {item.get('kind', '')}",
                            f"State: {item.get('state', '')}",
                            f"Detail: {item.get('detail', '')}",
                            f"Command: {item.get('command', '')}",
                            item.get("output", "") or "",
                        ]
                    )
                )
                + "</pre>"
            )
        live_block = "".join(parts)

    team_rows = "".join(
        f"<tr><td>{esc(member['name'])}</td><td>{esc(member['roll'])}</td><td>{esc(member['contribution'])}</td></tr>"
        for member in TEAM
    )
    account_rows = "".join(
        "<tr>"
        f"<td>{esc(row.get('username'))}</td><td>{esc(row.get('host'))}</td>"
        f"<td>{esc(row.get('password_observation'))}</td><td>{esc(row.get('risk'))}</td>"
        f"<td>{esc(row.get('source'))}</td></tr>"
        for row in context["accounts"]
    )
    privilege_blocks = "".join(
        f"<pre>{esc(item.get('statement'))}</pre><p><strong>{esc(item.get('severity_label'))}</strong> "
        f"· {esc(item.get('account'))} · {esc(item.get('related_finding'))}. {esc(item.get('analysis'))}</p>"
        for item in context["privileges"]
    )
    rules_html = "".join(
        f"<li><strong>{esc(rule['id'])}</strong> {esc(rule['rule'])} → {esc(rule['severity'])} ({esc(rule['finding'])}). "
        f"{esc(rule.get('note', ''))}</li>"
        for rule in rules()
    )
    remediation_html = "".join(
        f"<li><strong>{esc(item.get('title'))}</strong><br>Current: {esc(item.get('current'))}<br>"
        f"Recommended: {esc(item.get('recommended'))}</li>"
        for item in context["remediation"]
    )
    validation = context["validation"]
    configuration = context["configuration"]
    service = context["service_recorded"]
    tls = context["tls"]
    scope_line = (
        f"Confirmed for this session: {AUTH_STATEMENT}"
        if context.get("scope_confirmed")
        else "Live-check authorisation was not confirmed in this application session."
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Database Security Assessment Report</title>
<style>
  body {{ font-family: Segoe UI, Arial, sans-serif; color: #0f172a; margin: 32px; line-height: 1.45; }}
  h1 {{ font-size: 26px; margin-bottom: 0; }}
  h2 {{ border-bottom: 2px solid #0f766e; padding-bottom: 4px; margin-top: 28px; }}
  .meta {{ color: #475569; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0 18px; }}
  th, td {{ border: 1px solid #cbd5e1; padding: 6px 8px; vertical-align: top; text-align: left; }}
  th {{ background: #f1f5f9; }}
  pre {{ background: #0f172a; color: #e2e8f0; padding: 12px; overflow-x: auto; white-space: pre-wrap; }}
  .badge {{ font-weight: 700; }}
  .critical {{ color: #be123c; }}
  .high {{ color: #c2410c; }}
  .medium {{ color: #a16207; }}
  .columns {{ display: flex; gap: 16px; }}
  .columns > div {{ flex: 1; border: 1px solid #cbd5e1; padding: 12px; }}
  .warn {{ background: #fff7ed; border-left: 4px solid #ea580c; padding: 8px 12px; }}
</style>
</head>
<body>
<h1>Database Security Assessment Report</h1>
<p class="meta">Generated {esc(context['generated_at'])} (local time). Demo mode: {"yes" if context["demo_mode"] else "no"}.</p>
<h2>1. Project Information</h2>
<p><strong>{esc(profile.get('project'))}</strong><br>
{esc(profile.get('course'))}<br>
{esc(profile.get('program'))}<br>
{esc(profile.get('group'))} · Faculty: {esc(profile.get('faculty'))}<br>
Profile label: {esc(profile.get('label'))}</p>
<h2>2. Scope</h2>
<p>{esc(scope_line)}</p>
<p><strong>Allowed.</strong> {esc("; ".join(ALLOWED_ACTIONS))}</p>
<p><strong>Prohibited.</strong> {esc("; ".join(PROHIBITED_ACTIONS))}</p>
<h2>3. Target Information</h2>
<table>
<tr><th>Target</th><td>{esc(profile.get('target_name'))} ({esc(profile.get('target_ip'))})</td></tr>
<tr><th>Testing machine</th><td>{esc(profile.get('testing_machine'))} ({esc(profile.get('tester_ip'))})</td></tr>
<tr><th>Testing date</th><td>{esc(profile.get('testing_date'))}</td></tr>
<tr><th>Database</th><td>{esc(profile.get('database'))}</td></tr>
<tr><th>Status</th><td>{esc(profile.get('status'))}</td></tr>
</table>
<h2>4. Methodology</h2>
<p>{esc(" → ".join(WORKFLOW_STEPS))}</p>
<p>Results are labelled LIVE CHECK, IMPORTED EVIDENCE, or MANUAL OBSERVATION. The risk engine is a fixed rule list, not an AI model and not CVSS.</p>
<h2>5. Service Discovery</h2>
{live_block}
<div class="warn"><strong>{esc(RECORDED_BANNER)}</strong>
<p>Port {esc(service.get('port'))} · State {esc(service.get('state'))} · Service {esc(service.get('service'))} · Version {esc(service.get('version'))}</p>
<p>Reachable does not automatically mean vulnerable.</p></div>
<h2>6. Account Review</h2>
{paragraph(context['wildcard_explanation'])}
{paragraph(context['password_caveat'])}
<table>
<tr><th>Username</th><th>Host</th><th>Password field observation</th><th>Risk</th><th>Source</th></tr>
{account_rows}
</table>
<h2>7. Privilege Review</h2>
{privilege_blocks}
<h2>8. Configuration Review</h2>
<p>Listener: {esc(configuration.get('listener'))}<br>
Configuration: {esc(configuration.get('bind_address'))}</p>
{paragraph(configuration.get('bind_explanation', ''))}
{paragraph(configuration.get('bind_limitation', ''))}
<p>Risk: {esc(configuration.get('risk'))}</p>
<p>Recommended state: {esc(configuration.get('recommended'))}</p>
<h2>9. Safe Validation</h2>
<p><strong>{esc(validation.get('label'))}</strong> · IMPORTED EVIDENCE</p>
<p>Remote client {esc(validation.get('remote_client'))} {esc(validation.get('remote_client_ip'))}<br>
Target {esc(validation.get('target_ip'))}<br>
Account {esc(validation.get('account'))}</p>
<p>USER() = {esc(validation.get('user_function'))}. {esc(validation.get('user_explanation'))}<br>
CURRENT_USER() = {esc(validation.get('current_user_function'))}. {esc(validation.get('current_user_explanation'))}</p>
<p>Databases: {esc(", ".join(validation.get('databases', [])))}<br>
DVWA tables: {esc(", ".join(validation.get('dvwa_tables', [])))}</p>
<pre>{esc(validation.get('query'))}</pre>
<p>{esc(validation.get('query_result'))}</p>
<p>{esc(", ".join(validation.get('not_performed', [])))}</p>
<h3>TLS observation</h3>
<p>{esc(tls.get('summary'))}<br>{esc(tls.get('error'))}<br>
Recorded lab compatibility option: {esc(tls.get('compatibility_option'))}</p>
<div class="warn">{esc(tls.get('warning'))}<br>{esc(tls.get('limit'))}<br>{esc(tls.get('recommendation'))}</div>
<h2>10. Findings</h2>
<table>
<tr><th>ID</th><th>Title</th><th>Severity</th><th>Affected asset</th><th>Source</th></tr>
{''.join(finding_rows)}
</table>
<h2>11. Risk Prioritisation</h2>
<p>Critical: {counts['CRITICAL']} · High: {counts['HIGH']} · Medium: {counts['MEDIUM']} · Low: {counts['LOW']} · Informational: {counts['INFORMATIONAL']}</p>
<p><strong>{esc(context['overall'])}</strong></p>
<p>{esc(context['compromise_statement'])}</p>
<ul>{rules_html}</ul>
<h2>12. Remediation</h2>
<ol>{remediation_html}</ol>
<div class="columns">
  <div><h3>Before / observed</h3><ul>{''.join(f'<li>{esc(item)}</li>' for item in context['before'])}</ul></div>
  <div><h3>After / recommended</h3><ul>{''.join(f'<li>{esc(item)}</li>' for item in context['after'])}</ul></div>
</div>
<div class="warn">{esc(AFTER_DISCLAIMER)}</div>
<h2>13. Limitations</h2>
<ul>{''.join(f'<li>{esc(item)}</li>' for item in LIMITATIONS)}</ul>
<h2>14. Evidence Register</h2>
<table>
<tr><th>ID</th><th>Date/Time</th><th>Type</th><th>Target</th><th>Check</th><th>Result summary</th><th>Linked finding</th><th>Screenshot path</th></tr>
{''.join(evidence_rows)}
</table>
<h2>15. Team Contribution</h2>
<table>
<tr><th>Name</th><th>Roll number</th><th>Contribution</th></tr>
{team_rows}
</table>
</body>
</html>
"""


def write_findings_csv(path: Path, findings: list[dict[str, Any]]) -> None:
    fields = [
        "id",
        "title",
        "affected",
        "severity",
        "evidence",
        "description",
        "impact",
        "recommendation",
        "verification",
        "source",
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for finding in sort_findings(findings):
            writer.writerow({key: finding.get(key, "") for key in fields})


def write_evidence_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    fields = [
        "id",
        "datetime",
        "source",
        "target",
        "check",
        "result",
        "linked_finding",
        "evidence_type",
        "screenshot",
    ]
    with path.open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: row.get(key, "") for key in fields})


def write_reports(folder: Path, context: dict[str, Any]) -> dict[str, Path]:
    """Write TXT, HTML, and both CSV files. Raise OSError if the folder is not writable."""
    paths = report_paths(folder)
    paths["txt"].write_text(build_text_report(context), encoding="utf-8")
    paths["html"].write_text(build_html_report(context), encoding="utf-8")
    write_findings_csv(paths["findings_csv"], context["findings"])
    write_evidence_csv(paths["evidence_csv"], context["evidence"])
    return paths
