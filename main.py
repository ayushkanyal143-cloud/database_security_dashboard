"""Start the Database Security Assessment Dashboard.

Run from this folder:

    python main.py

Optional classroom/developer check (opens no lasting window):

    python main.py --self-test
"""

from __future__ import annotations

import sys
import tkinter as tk


def run_self_test() -> None:
    """Exercise loading, safety gates, demo mode, and report writing."""
    from pathlib import Path

    from config import (
        DEMO_BANNER,
        EVIDENCE_PATH,
        FINDINGS_PATH,
        PROFILE_PATH,
        RECORDED_BANNER,
        default_evidence_store,
        default_findings_store,
        default_profile,
    )
    from modules.evidence import load_json_file, save_json_file
    from modules.service_check import (
        check_tcp_port,
        command_is_approved,
        mysql_info_command,
        run_approved_nmap,
        service_version_command,
    )
    from modules.target import validate_lab_target
    from app import DashboardApp

    root = tk.Tk()
    root.withdraw()
    app = DashboardApp(root)
    app.update = root.update  # type: ignore[method-assign]
    root.update_idletasks()

    for page in (
        "dashboard",
        "target",
        "service",
        "accounts",
        "privileges",
        "configuration",
        "validation",
        "risk",
        "remediation",
        "evidence",
        "report",
        "about",
    ):
        app.show_page(page)
        root.update_idletasks()

    app.activate_demo_mode()
    assert app.demo_mode is True
    assert DEMO_BANNER in app.banner_var.get()
    assert RECORDED_BANNER in app.banner_var.get()
    findings = app.findings_store["findings"]
    assert [item["id"] for item in findings] == ["F-01", "F-02", "F-03", "F-04", "F-05", "F-06"]
    assert [item["severity"] for item in findings] == ["CRITICAL", "HIGH", "HIGH", "HIGH", "HIGH", "MEDIUM"]

    app.start_port_check()
    assert app.port_state_var.get() == "LOCKED"

    ok, _message = validate_lab_target("999.1.1.1")
    assert ok is False
    ok, _message = validate_lab_target("8.8.8.8")
    assert ok is False
    ok, message = validate_lab_target("192.168.227.128")
    assert ok is True, message
    refused = run_approved_nmap(["nmap", "-p", "22", "127.0.0.1"], "127.0.0.1")
    assert refused["state"] == "REFUSED"
    assert command_is_approved(service_version_command("192.168.227.128"), "192.168.227.128")
    assert command_is_approved(mysql_info_command("192.168.227.128"), "192.168.227.128")

    local = check_tcp_port("127.0.0.1", timeout=2.0)
    assert local["source"] == "LIVE CHECK"
    assert local["state"] in {"REACHABLE", "PORT CLOSED", "UNREACHABLE", "NOT REACHABLE", "ERROR"}

    app.generate_report(open_after=False)
    preview = app.report_preview.get("1.0", "end")
    for phrase in (
        "Group 10",
        "F-01",
        "guest@%",
        "0.0.0.0",
        "RECORDED LAB EVIDENCE",
        "--skip-ssl",
        "NOT a production security recommendation",
        "Ayush Singh Kanyal",
    ):
        assert phrase in preview, phrase

    original_findings = FINDINGS_PATH.read_text(encoding="utf-8")
    FINDINGS_PATH.write_text("{ this is not json", encoding="utf-8")
    loaded, warning = load_json_file(FINDINGS_PATH, default_findings_store())
    assert warning is not None
    assert loaded["findings"][0]["id"] == "F-01"
    FINDINGS_PATH.write_text(original_findings, encoding="utf-8")

    app.evidence_store = default_evidence_store()
    assert save_json_file(EVIDENCE_PATH, app.evidence_store) is None
    assert save_json_file(PROFILE_PATH, default_profile()) is None
    assert save_json_file(FINDINGS_PATH, default_findings_store()) is None
    corrupt_backup = FINDINGS_PATH.with_name(FINDINGS_PATH.name + ".corrupt.bak")
    if corrupt_backup.exists():
        corrupt_backup.unlink()

    # Confirm the dangerous patterns are absent from the implementation.
    root_dir = Path(__file__).resolve().parent
    banned = ("shell=True", "mysql-brute", "mysql-empty-password", "DROP TABLE", "hydra")
    for path in list(root_dir.glob("*.py")) + list((root_dir / "modules").glob("*.py")):
        text = path.read_text(encoding="utf-8")
        for token in banned:
            assert token not in text, f"{token} found in {path.name}"

    root.destroy()
    print("SELFTEST OK")


def main() -> None:
    from app import DashboardApp, prepare_windows_dpi

    prepare_windows_dpi()
    if "--self-test" in sys.argv:
        run_self_test()
        return
    root = tk.Tk()
    DashboardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
