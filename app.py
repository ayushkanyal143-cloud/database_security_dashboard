"""Desktop interface for the Database Security Assessment Dashboard.

The window is a classroom view of one authorised lab assessment.
Recorded observations, manual notes, and live checks are labelled separately.
No page can type a shell command, log in to MySQL, or change the database.
"""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable

import config
from modules.analysis import analyse_account
from modules.evidence import load_json_file, next_evidence_id, save_json_file
from modules.report_generator import build_text_report, write_reports
from modules.risk_engine import count_by_severity, filter_findings, rules
from modules.service_check import (
    check_tcp_port,
    command_is_approved,
    format_command,
    mysql_info_command,
    nmap_status_message,
    run_approved_nmap,
    service_version_command,
)
from modules.target import profile_differs_from_recording, validate_lab_target, validate_profile_fields

FONT = config.FONT_FAMILY
MONO = config.FONT_MONO


class DashboardApp:
    """Twelve-page assessment dashboard."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(config.WINDOW_TITLE)
        self.root.geometry("1280x800")
        self.root.minsize(1100, 700)
        self.root.configure(bg=config.COLOR_BG)

        self.demo_mode = False
        self.busy = False
        self._suspend_traces = False
        self.current_page = "dashboard"
        self.live_results: list[dict[str, Any]] = []
        self.startup_warnings: list[str] = []
        self.nav_buttons: dict[str, tk.Button] = {}
        self.live_buttons: list[tk.Button] = []
        self.fact_value_widgets: list[tk.Label] = []
        self.last_report_paths: dict[str, Path] = {}

        self.scope_var = tk.BooleanVar(value=False)
        self.banner_var = tk.StringVar(
            value="Every result is labelled LIVE CHECK, IMPORTED EVIDENCE, or MANUAL OBSERVATION."
        )
        self.status_var = tk.StringVar(value="Ready. No live check has been run.")
        self.mismatch_var = tk.StringVar(value="")
        self.nmap_status_var = tk.StringVar(value=nmap_status_message())
        self.service_cmd_var = tk.StringVar(value="")
        self.mysql_cmd_var = tk.StringVar(value="")
        self.port_state_var = tk.StringVar(value="Not run in this session")
        self.port_detail_var = tk.StringVar(
            value="A live reachability result will appear here after you run the check."
        )
        self.analysis_var = tk.StringVar(value="Enter a manual account observation to analyse it.")
        self.report_status_var = tk.StringVar(value="No report has been generated in this session.")

        self._load_stores()
        self._init_vars()
        self._configure_style()
        self._build_layout()
        self._fill_dynamic_tables()
        self._refresh_command_preview()
        self._update_cards()
        self.show_page("dashboard")
        for warning in self.startup_warnings:
            self.log("Data warning", warning)
        self.log("Application started", "No network checks were run at startup.")

    # ------------------------------------------------------------------
    # Data
    # ------------------------------------------------------------------

    def _load_stores(self) -> None:
        warnings = config.ensure_default_files()
        self.startup_warnings.extend(warnings)
        self.profile, warning = load_json_file(config.PROFILE_PATH, config.default_profile())
        if warning:
            self.startup_warnings.append(warning)
        self.findings_store, warning = load_json_file(config.FINDINGS_PATH, config.default_findings_store())
        if warning:
            self.startup_warnings.append(warning)
        self.evidence_store, warning = load_json_file(config.EVIDENCE_PATH, config.default_evidence_store())
        if warning:
            self.startup_warnings.append(warning)
        self.activity, warning = load_json_file(config.ACTIVITY_PATH, [])
        if warning:
            self.startup_warnings.append(warning)
        if not isinstance(self.activity, list):
            self.activity = []

    def _init_vars(self) -> None:
        self.vars: dict[str, tk.StringVar] = {}
        for key in (
            "target_name",
            "target_ip",
            "testing_machine",
            "tester_ip",
            "testing_date",
            "faculty",
            "group",
        ):
            self.vars[key] = tk.StringVar(value=str(self.profile.get(key, "")))
            self.vars[key].trace_add("write", self._on_profile_edit)
        self.card_vars = {
            "target": tk.StringVar(),
            "target_sub": tk.StringVar(),
            "database": tk.StringVar(),
            "database_sub": tk.StringVar(),
            "port": tk.StringVar(),
            "port_sub": tk.StringVar(),
            "critical": tk.StringVar(),
            "high": tk.StringVar(),
            "medium": tk.StringVar(),
        }

    def _on_profile_edit(self, *_args: object) -> None:
        if self._suspend_traces:
            return
        if self.scope_var.get():
            self.scope_var.set(False)
            self._sync_live_buttons()
            self.set_status("Target fields changed. Confirm the authorised lab again before a live check.")
        self._refresh_command_preview()
        self._update_cards()

    def _apply_profile_to_vars(self) -> None:
        self._suspend_traces = True
        for key, variable in self.vars.items():
            variable.set(str(self.profile.get(key, "")))
        self._suspend_traces = False
        self._refresh_command_preview()
        self._update_cards()

    def log(self, action: str, detail: str = "") -> None:
        entry = {
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "action": action,
            "detail": detail,
        }
        self.activity.append(entry)
        self.activity = self.activity[-200:]
        save_json_file(config.ACTIVITY_PATH, self.activity)
        message = action if not detail else f"{action}: {detail}"
        self.status_var.set(message[:220])
        widget = getattr(self, "activity_text", None)
        if widget is not None:
            widget.configure(state="normal")
            widget.insert("end", f"{entry['timestamp']}  {message}\n")
            widget.see("end")
            widget.configure(state="disabled")

    def set_status(self, message: str) -> None:
        self.status_var.set(message[:220])

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------

    def _configure_style(self) -> None:
        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Treeview",
            background=config.COLOR_CARD,
            fieldbackground=config.COLOR_CARD,
            foreground=config.COLOR_TEXT,
            rowheight=28,
            borderwidth=0,
            font=(FONT, 10),
        )
        style.configure(
            "Treeview.Heading",
            background=config.COLOR_CARD_2,
            foreground=config.COLOR_TEXT,
            relief="flat",
            font=(FONT, 10, "bold"),
        )
        style.map("Treeview", background=[("selected", "#155E75")], foreground=[("selected", "#F8FAFC")])
        style.configure("Vertical.TScrollbar", background=config.COLOR_CARD_2, troughcolor=config.COLOR_BG)

    def _build_layout(self) -> None:
        header = tk.Frame(self.root, bg=config.COLOR_HEADER, height=72)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Frame(header, bg=config.COLOR_ACCENT, width=6).pack(side="left", fill="y")
        titles = tk.Frame(header, bg=config.COLOR_HEADER)
        titles.pack(side="left", fill="both", expand=True, padx=16, pady=10)
        tk.Label(
            titles,
            text="Database Security Assessment Dashboard",
            bg=config.COLOR_HEADER,
            fg=config.COLOR_TEXT,
            font=(FONT, 16, "bold"),
            anchor="w",
        ).pack(fill="x")
        tk.Label(
            titles,
            text="Group 10  |  Ethical Hacking & Penetration Testing  |  Approved isolated lab only",
            bg=config.COLOR_HEADER,
            fg=config.COLOR_MUTED,
            font=(FONT, 10),
            anchor="w",
        ).pack(fill="x")
        self.demo_button = self._button(header, "DEMO MODE", self.activate_demo_mode, "demo")
        self.demo_button.pack(side="right", padx=16, pady=16)

        self.banner = tk.Label(
            self.root,
            textvariable=self.banner_var,
            bg=config.COLOR_CARD,
            fg=config.COLOR_YELLOW,
            font=(FONT, 10, "bold"),
            anchor="w",
            padx=16,
            pady=8,
        )
        self.banner.pack(fill="x")

        body = tk.Frame(self.root, bg=config.COLOR_BG)
        body.pack(fill="both", expand=True)
        sidebar = tk.Frame(body, bg=config.COLOR_SIDEBAR, width=250)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)
        tk.Label(
            sidebar,
            text="ASSESSMENT",
            bg=config.COLOR_SIDEBAR,
            fg=config.COLOR_ACCENT,
            font=(FONT, 9, "bold"),
            anchor="w",
            padx=16,
        ).pack(fill="x", pady=(16, 6))
        for key, label in config.NAV_ITEMS:
            button = tk.Button(
                sidebar,
                text=f"  {label}",
                anchor="w",
                command=lambda page=key: self.show_page(page),
                bg=config.COLOR_SIDEBAR,
                fg=config.COLOR_TEXT,
                activebackground=config.COLOR_NAV_ACTIVE,
                activeforeground=config.COLOR_ACCENT,
                relief="flat",
                bd=0,
                padx=12,
                pady=7,
                font=(FONT, 10),
                cursor="hand2",
            )
            button.pack(fill="x", padx=8, pady=1)
            self.nav_buttons[key] = button
        tk.Label(
            sidebar,
            text="Live actions need the\nauthorisation checkbox.\nStartup runs nothing.",
            bg=config.COLOR_SIDEBAR,
            fg=config.COLOR_MUTED,
            font=(FONT, 9),
            justify="left",
            padx=16,
        ).pack(side="bottom", fill="x", pady=16)

        self.content = tk.Frame(body, bg=config.COLOR_BG)
        self.content.pack(side="left", fill="both", expand=True)
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)

        self.pages: dict[str, tk.Frame] = {}
        self.canvases: dict[str, tk.Canvas] = {}
        builders: dict[str, Callable[[tk.Frame], None]] = {
            "dashboard": self._page_dashboard,
            "target": self._page_target,
            "service": self._page_service,
            "accounts": self._page_accounts,
            "privileges": self._page_privileges,
            "configuration": self._page_configuration,
            "validation": self._page_validation,
            "risk": self._page_risk,
            "remediation": self._page_remediation,
            "evidence": self._page_evidence,
            "report": self._page_report,
            "about": self._page_about,
        }
        for key, builder in builders.items():
            outer, inner, canvas = self._page_shell()
            builder(inner)
            self.pages[key] = outer
            self.canvases[key] = canvas

        status = tk.Frame(self.root, bg="#060C16", height=28)
        status.pack(fill="x")
        tk.Label(
            status,
            textvariable=self.status_var,
            bg="#060C16",
            fg=config.COLOR_MUTED,
            font=(FONT, 9),
            anchor="w",
            padx=12,
        ).pack(fill="x")

    def _page_shell(self) -> tuple[tk.Frame, tk.Frame, tk.Canvas]:
        outer = tk.Frame(self.content, bg=config.COLOR_BG)
        outer.grid(row=0, column=0, sticky="nsew")
        canvas = tk.Canvas(outer, bg=config.COLOR_BG, highlightthickness=0, bd=0)
        scrollbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        inner = tk.Frame(canvas, bg=config.COLOR_BG)
        window_id = canvas.create_window((0, 0), window=inner, anchor="nw")

        def _on_inner(_event: tk.Event) -> None:
            canvas.configure(scrollregion=canvas.bbox("all"))

        def _on_canvas(event: tk.Event) -> None:
            canvas.itemconfigure(window_id, width=event.width)

        def _on_wheel(event: tk.Event) -> None:
            if getattr(event, "delta", 0):
                canvas.yview_scroll(int(-event.delta / 120), "units")
            elif getattr(event, "num", None) == 4:
                canvas.yview_scroll(-1, "units")
            elif getattr(event, "num", None) == 5:
                canvas.yview_scroll(1, "units")

        inner.bind("<Configure>", _on_inner)
        canvas.bind("<Configure>", _on_canvas)
        canvas.bind("<Enter>", lambda _e: canvas.bind_all("<MouseWheel>", _on_wheel))
        canvas.bind("<Leave>", lambda _e: canvas.unbind_all("<MouseWheel>"))
        scrollbar.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        body = tk.Frame(inner, bg=config.COLOR_BG)
        body.pack(fill="both", expand=True, padx=22, pady=16)
        return outer, body, canvas

    def show_page(self, key: str) -> None:
        page = self.pages.get(key)
        if page is None:
            return
        page.tkraise()
        self.current_page = key
        canvas = self.canvases.get(key)
        if canvas is not None:
            canvas.yview_moveto(0)
        for name, button in self.nav_buttons.items():
            if name == key:
                button.configure(bg=config.COLOR_NAV_ACTIVE, fg=config.COLOR_ACCENT)
            else:
                button.configure(bg=config.COLOR_SIDEBAR, fg=config.COLOR_TEXT)

    def _heading(self, parent: tk.Frame, title: str, subtitle: str) -> None:
        tk.Label(parent, text=title, bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 20, "bold"), anchor="w").pack(fill="x")
        tk.Label(
            parent,
            text=subtitle,
            bg=config.COLOR_BG,
            fg=config.COLOR_MUTED,
            font=(FONT, 10),
            anchor="w",
            justify="left",
            wraplength=900,
        ).pack(fill="x", pady=(2, 12))

    def _button(self, parent: tk.Widget, text: str, command: Callable[[], None], kind: str = "primary") -> tk.Button:
        palette = {
            "primary": (config.COLOR_ACCENT_DARK, config.COLOR_TEXT),
            "demo": ("#06B6D4", "#041018"),
            "ghost": (config.COLOR_CARD_2, config.COLOR_TEXT),
            "ok": ("#166534", "#F0FDF4"),
        }
        background, foreground = palette.get(kind, palette["primary"])
        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=background,
            fg=foreground,
            activebackground=config.COLOR_ACCENT,
            activeforeground="#041018",
            disabledforeground="#64748B",
            relief="flat",
            bd=0,
            padx=12,
            pady=8,
            font=(FONT, 10, "bold"),
            cursor="hand2",
        )

    def _card(self, parent: tk.Widget, title: str, value: tk.StringVar, subtitle: tk.StringVar, accent: str) -> tk.Frame:
        frame = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=config.COLOR_BORDER, highlightthickness=1)
        tk.Frame(frame, bg=accent, height=4).pack(fill="x")
        tk.Label(frame, text=title.upper(), bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 8, "bold")).pack(anchor="w", padx=12, pady=(8, 0))
        tk.Label(frame, textvariable=value, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 14, "bold"), anchor="w").pack(fill="x", padx=12)
        tk.Label(
            frame,
            textvariable=subtitle,
            bg=config.COLOR_CARD,
            fg=config.COLOR_MUTED,
            font=(FONT, 9),
            anchor="w",
            justify="left",
            wraplength=200,
        ).pack(fill="x", padx=12, pady=(0, 10))
        return frame

    def _callout(self, parent: tk.Widget, title: str, body: str, accent: str) -> tk.Frame:
        frame = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=accent, highlightthickness=1)
        tk.Label(frame, text=title, bg=config.COLOR_CARD, fg=accent, font=(FONT, 10, "bold"), anchor="w").pack(fill="x", padx=12, pady=(8, 2))
        tk.Label(
            frame,
            text=body,
            bg=config.COLOR_CARD,
            fg=config.COLOR_TEXT,
            font=(FONT, 10),
            anchor="w",
            justify="left",
            wraplength=880,
        ).pack(fill="x", padx=12, pady=(0, 10))
        return frame

    def _source_pill(self, parent: tk.Widget, evidence_type: str) -> None:
        colors = {
            "LIVE CHECK": ("#083344", config.COLOR_ACCENT),
            "IMPORTED EVIDENCE": ("#431407", config.COLOR_ORANGE),
            "MANUAL OBSERVATION": ("#2E1065", config.COLOR_MANUAL),
            "RECORDED LAB EVIDENCE": ("#431407", config.COLOR_ORANGE),
        }
        background, foreground = colors.get(evidence_type, ("#1E293B", config.COLOR_TEXT))
        tk.Label(
            parent,
            text=f"  {evidence_type}  ",
            bg=background,
            fg=foreground,
            font=(FONT, 8, "bold"),
        ).pack(anchor="w", pady=(0, 6))

    def _mono_block(self, parent: tk.Widget, text: str, height: int = 3) -> tk.Text:
        widget = tk.Text(
            parent,
            height=height,
            bg="#07111E",
            fg="#A5F3FC",
            font=(MONO, 11),
            relief="flat",
            wrap="word",
            padx=12,
            pady=8,
            highlightthickness=1,
            highlightbackground=config.COLOR_BORDER,
        )
        widget.insert("1.0", text)
        widget.configure(state="disabled")
        widget.pack(fill="x", pady=(0, 8))
        return widget

    def _make_tree(self, parent: tk.Widget, columns: list[tuple[str, str, int]], height: int = 8) -> ttk.Treeview:
        holder = tk.Frame(parent, bg=config.COLOR_BG)
        holder.pack(fill="x", pady=(0, 8))
        names = [item[0] for item in columns]
        tree = ttk.Treeview(holder, columns=names, show="headings", height=height)
        for name, heading, width in columns:
            tree.heading(name, text=heading)
            tree.column(name, width=width, anchor="w", stretch=True)
        scroll = ttk.Scrollbar(holder, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        for severity, color in (
            ("CRITICAL", config.COLOR_CRITICAL),
            ("HIGH", config.COLOR_ORANGE),
            ("MEDIUM", config.COLOR_YELLOW),
            ("LOW", config.COLOR_GREEN),
            ("INFORMATIONAL", config.COLOR_ACCENT),
        ):
            tree.tag_configure(severity, foreground=color)
        return tree

    def _labeled_entry(self, parent: tk.Widget, label: str, variable: tk.StringVar) -> None:
        tk.Label(parent, text=label, bg=config.COLOR_BG, fg=config.COLOR_MUTED, font=(FONT, 9, "bold"), anchor="w").pack(fill="x", pady=(8, 2))
        entry = tk.Entry(
            parent,
            textvariable=variable,
            bg=config.COLOR_INPUT,
            fg=config.COLOR_TEXT,
            insertbackground=config.COLOR_TEXT,
            relief="flat",
            font=(FONT, 11),
            highlightthickness=1,
            highlightbackground=config.COLOR_BORDER,
        )
        entry.pack(fill="x", ipady=6)

    # ------------------------------------------------------------------
    # Pages
    # ------------------------------------------------------------------

    def _page_dashboard(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Dashboard",
            "Classroom view of the approved lab assessment. Recorded evidence stays labelled even when Demo Mode is on.",
        )
        facts = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=config.COLOR_BORDER, highlightthickness=1)
        facts.pack(fill="x", pady=(0, 12))
        info = [
            ("PROJECT", self.profile.get("project", "")),
            ("TARGET", f"{self.profile.get('target_name', '')}\n{self.profile.get('target_ip', '')}"),
            ("TESTER", f"{self.profile.get('testing_machine', '')}\n{self.profile.get('tester_ip', '')}"),
            ("DATABASE", str(self.profile.get("database", ""))),
            ("STATUS", str(self.profile.get("status", ""))),
            ("PROFILE", str(self.profile.get("label", ""))),
        ]
        for index, (label, value) in enumerate(info):
            cell = tk.Frame(facts, bg=config.COLOR_CARD)
            cell.grid(row=index // 3, column=index % 3, sticky="nsew", padx=14, pady=10)
            facts.grid_columnconfigure(index % 3, weight=1)
            tk.Label(cell, text=label, bg=config.COLOR_CARD, fg=config.COLOR_ACCENT, font=(FONT, 8, "bold")).pack(anchor="w")
            value_label = tk.Label(cell, text=value, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 11, "bold"), justify="left")
            value_label.pack(anchor="w")
            self.fact_value_widgets.append(value_label)
        self.dashboard_facts = facts

        tk.Label(
            parent,
            textvariable=self.mismatch_var,
            bg=config.COLOR_BG,
            fg=config.COLOR_ORANGE,
            font=(FONT, 10, "bold"),
            anchor="w",
            justify="left",
            wraplength=900,
        ).pack(fill="x", pady=(0, 8))

        grid = tk.Frame(parent, bg=config.COLOR_BG)
        grid.pack(fill="x")
        cards = [
            ("Target", "target", "target_sub", config.COLOR_ACCENT),
            ("Database", "database", "database_sub", config.COLOR_ACCENT),
            ("Open Database Port", "port", "port_sub", config.COLOR_ACCENT),
            ("Critical Findings", "critical", "critical", config.COLOR_CRITICAL),
            ("High Findings", "high", "high", config.COLOR_ORANGE),
            ("Medium Findings", "medium", "medium", config.COLOR_YELLOW),
        ]
        # Subtitles for the three severity cards are fixed phrases, not the count variable.
        subtitles = {
            "target": "target_sub",
            "database": "database_sub",
            "port": "port_sub",
        }
        fixed_sub = {
            "critical": "Recorded finding F-01",
            "high": "Recorded findings F-02 to F-05",
            "medium": "Recorded finding F-06",
        }
        for index, (title, key, _sub, accent) in enumerate(cards):
            if key in fixed_sub:
                subtitle_var = tk.StringVar(value=fixed_sub[key])
            else:
                subtitle_var = self.card_vars[subtitles[key]]
            card = self._card(grid, title, self.card_vars[key], subtitle_var, accent)
            card.grid(row=index // 3, column=index % 3, sticky="nsew", padx=6, pady=6)
            grid.grid_columnconfigure(index % 3, weight=1)

        lower = tk.Frame(parent, bg=config.COLOR_BG)
        lower.pack(fill="both", expand=True, pady=(8, 0))
        flow = tk.Frame(lower, bg=config.COLOR_CARD, highlightbackground=config.COLOR_BORDER, highlightthickness=1)
        flow.pack(side="left", fill="both", expand=True, padx=(0, 8))
        tk.Label(flow, text="ASSESSMENT WORKFLOW", bg=config.COLOR_CARD, fg=config.COLOR_ACCENT, font=(FONT, 9, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        for index, step in enumerate(config.WORKFLOW_STEPS):
            row = tk.Frame(flow, bg=config.COLOR_CARD)
            row.pack(fill="x", padx=12, pady=1)
            tk.Label(row, text=f"{index + 1:02d}", bg=config.COLOR_CARD, fg=config.COLOR_ACCENT, font=(FONT, 10, "bold"), width=3).pack(side="left")
            tk.Label(row, text=step, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 11)).pack(side="left")
            if index < len(config.WORKFLOW_STEPS) - 1:
                tk.Label(flow, text="↓", bg=config.COLOR_CARD, fg=config.COLOR_BORDER, font=(FONT, 8)).pack(anchor="w", padx=22)
        tk.Label(flow, text="", bg=config.COLOR_CARD).pack(pady=4)

        side = tk.Frame(lower, bg=config.COLOR_BG)
        side.pack(side="left", fill="both", expand=True)
        self._callout(
            side,
            "HOW TO READ A RESULT",
            "LIVE CHECK — produced by a button in this session.\n"
            "IMPORTED EVIDENCE — loaded from the recorded 22 November 2026 lab notes.\n"
            "MANUAL OBSERVATION — typed by the operator. It does not create a new finding.",
            config.COLOR_ACCENT,
        ).pack(fill="x", pady=(0, 8))
        tk.Label(side, text="ACTIVITY LOG", bg=config.COLOR_BG, fg=config.COLOR_MUTED, font=(FONT, 8, "bold")).pack(anchor="w")
        self.activity_text = tk.Text(
            side,
            height=12,
            bg=config.COLOR_CARD,
            fg=config.COLOR_MUTED,
            font=(MONO, 9),
            relief="flat",
            wrap="word",
            padx=8,
            pady=8,
            highlightthickness=1,
            highlightbackground=config.COLOR_BORDER,
        )
        self.activity_text.pack(fill="both", expand=True, pady=(4, 0))
        self.activity_text.configure(state="disabled")

    def _page_target(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Target & Scope",
            "Approved Lab Demo Profile. Edit the fields only for an authorised isolated lab, then confirm before any live check.",
        )
        form = tk.Frame(parent, bg=config.COLOR_BG)
        form.pack(fill="x")
        labels = [
            ("target_name", "Target name"),
            ("target_ip", "Target IP"),
            ("testing_machine", "Testing machine"),
            ("tester_ip", "Tester IP"),
            ("testing_date", "Testing date"),
            ("faculty", "Faculty"),
            ("group", "Project group"),
        ]
        for key, label in labels:
            self._labeled_entry(form, label, self.vars[key])
        self._button(form, "Save lab profile", self.save_profile, "primary").pack(anchor="w", pady=12)

        check = tk.Checkbutton(
            parent,
            text=config.AUTH_STATEMENT,
            variable=self.scope_var,
            command=self._on_scope_toggle,
            bg=config.COLOR_BG,
            fg=config.COLOR_TEXT,
            selectcolor=config.COLOR_INPUT,
            activebackground=config.COLOR_BG,
            activeforeground=config.COLOR_ACCENT,
            font=(FONT, 12, "bold"),
            anchor="w",
            justify="left",
            wraplength=860,
        )
        check.pack(fill="x", pady=(4, 12))

        columns = tk.Frame(parent, bg=config.COLOR_BG)
        columns.pack(fill="x")
        allowed = tk.Frame(columns, bg="#052E1A", highlightbackground=config.COLOR_GREEN, highlightthickness=1)
        allowed.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(allowed, text="ALLOWED", bg="#052E1A", fg=config.COLOR_GREEN, font=(FONT, 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        for item in config.ALLOWED_ACTIONS:
            tk.Label(allowed, text=f"•  {item}", bg="#052E1A", fg=config.COLOR_TEXT, font=(FONT, 10), anchor="w").pack(fill="x", padx=12)
        tk.Label(allowed, text="", bg="#052E1A").pack(pady=4)
        blocked = tk.Frame(columns, bg="#3F1018", highlightbackground=config.COLOR_CRITICAL, highlightthickness=1)
        blocked.pack(side="left", fill="both", expand=True, padx=(6, 0))
        tk.Label(blocked, text="PROHIBITED", bg="#3F1018", fg=config.COLOR_CRITICAL, font=(FONT, 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        for item in config.PROHIBITED_ACTIONS:
            tk.Label(blocked, text=f"•  {item}", bg="#3F1018", fg=config.COLOR_TEXT, font=(FONT, 10), anchor="w").pack(fill="x", padx=12)
        tk.Label(blocked, text="", bg="#3F1018").pack(pady=4)

    def _page_service(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Service Discovery",
            "Live checks run only after scope confirmation, and only against the validated lab address on TCP/3306.",
        )
        self._callout(
            parent,
            "LIVE CHECKS ARE BUTTON-DRIVEN",
            "Nothing on this page runs when the application opens. Reachable does not automatically mean vulnerable.",
            config.COLOR_ACCENT,
        ).pack(fill="x", pady=(0, 8))

        live = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=config.COLOR_ACCENT, highlightthickness=1)
        live.pack(fill="x", pady=(0, 10))
        inner = tk.Frame(live, bg=config.COLOR_CARD)
        inner.pack(fill="x", padx=12, pady=10)
        self._source_pill(inner, "LIVE CHECK")
        tk.Label(inner, text="TCP/3306 reachability", bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 13, "bold")).pack(anchor="w")
        tk.Label(
            inner,
            text="Uses Python socket.connect_ex. No data is sent after the TCP handshake, and MySQL is not authenticated.",
            bg=config.COLOR_CARD,
            fg=config.COLOR_MUTED,
            font=(FONT, 10),
            wraplength=880,
            justify="left",
        ).pack(anchor="w", pady=(2, 8))
        meta = tk.Frame(inner, bg=config.COLOR_CARD)
        meta.pack(fill="x")
        tk.Label(meta, text="Target IP", bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 8, "bold")).grid(row=0, column=0, sticky="w")
        tk.Label(meta, text="Port", bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 8, "bold")).grid(row=0, column=1, sticky="w", padx=24)
        tk.Label(meta, text="Reachability", bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 8, "bold")).grid(row=0, column=2, sticky="w")
        tk.Label(meta, textvariable=self.vars["target_ip"], bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 12, "bold")).grid(row=1, column=0, sticky="w")
        tk.Label(meta, text="TCP/3306", bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 12, "bold")).grid(row=1, column=1, sticky="w", padx=24)
        tk.Label(meta, textvariable=self.port_state_var, bg=config.COLOR_CARD, fg=config.COLOR_ACCENT, font=(FONT, 12, "bold")).grid(row=1, column=2, sticky="w")
        tk.Label(inner, textvariable=self.port_detail_var, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 10), wraplength=880, justify="left").pack(anchor="w", pady=(8, 8))
        port_button = self._button(inner, "Check TCP/3306 reachability", self.start_port_check, "primary")
        port_button.pack(anchor="w")
        self.live_buttons.append(port_button)

        nmap_box = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=config.COLOR_BORDER, highlightthickness=1)
        nmap_box.pack(fill="x", pady=(0, 10))
        box = tk.Frame(nmap_box, bg=config.COLOR_CARD)
        box.pack(fill="x", padx=12, pady=10)
        tk.Label(box, text="Approved Nmap checks (optional)", bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 13, "bold")).pack(anchor="w")
        tk.Label(box, textvariable=self.nmap_status_var, bg=config.COLOR_CARD, fg=config.COLOR_YELLOW, font=(FONT, 10), wraplength=880, justify="left").pack(anchor="w", pady=(2, 6))
        tk.Label(box, text="The command is built inside the program. There is no command box and the shell is not used.", bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 10), wraplength=880, justify="left").pack(anchor="w")
        tk.Label(box, text="Run Approved Nmap Service Check", bg=config.COLOR_CARD, fg=config.COLOR_ACCENT, font=(FONT, 10, "bold")).pack(anchor="w", pady=(8, 2))
        tk.Label(box, textvariable=self.service_cmd_var, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(MONO, 11)).pack(anchor="w")
        service_button = self._button(box, "Run Approved Nmap Service Check", lambda: self.start_nmap("service"), "primary")
        service_button.pack(anchor="w", pady=(4, 8))
        self.live_buttons.append(service_button)
        tk.Label(box, text="Collect MySQL Service Information", bg=config.COLOR_CARD, fg=config.COLOR_ACCENT, font=(FONT, 10, "bold")).pack(anchor="w", pady=(4, 2))
        tk.Label(box, textvariable=self.mysql_cmd_var, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(MONO, 11)).pack(anchor="w")
        tk.Label(box, text=config.MYSQL_INFO_NOTE, bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 10), wraplength=880, justify="left").pack(anchor="w", pady=(2, 4))
        info_button = self._button(box, "Collect MySQL Service Information", lambda: self.start_nmap("mysql-info"), "primary")
        info_button.pack(anchor="w")
        self.live_buttons.append(info_button)
        tk.Label(box, text="Live command output", bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 9, "bold")).pack(anchor="w", pady=(12, 4))
        self.output_text = tk.Text(
            box,
            height=12,
            bg="#07111E",
            fg=config.COLOR_TEXT,
            font=(MONO, 10),
            relief="flat",
            wrap="word",
            padx=8,
            pady=8,
        )
        self.output_text.pack(fill="x")
        self.output_text.insert("1.0", "Approved command output will appear here. It is not recorded lab evidence until you save it.")
        self.output_text.configure(state="disabled")
        save_button = self._button(box, "Save this live output as evidence", self.save_live_output, "ok")
        save_button.pack(anchor="w", pady=(8, 0))

        recorded = tk.Frame(parent, bg="#2A1608", highlightbackground=config.COLOR_ORANGE, highlightthickness=1)
        recorded.pack(fill="x", pady=(4, 8))
        rec = tk.Frame(recorded, bg="#2A1608")
        rec.pack(fill="x", padx=12, pady=10)
        tk.Label(rec, text=config.RECORDED_BANNER, bg="#2A1608", fg=config.COLOR_ORANGE, font=(FONT, 11, "bold")).pack(anchor="w")
        tk.Label(
            rec,
            text="These four values were imported from the 22 November 2026 lab notes. Opening this page does not scan the host.",
            bg="#2A1608",
            fg=config.COLOR_TEXT,
            font=(FONT, 10),
            wraplength=880,
            justify="left",
        ).pack(anchor="w", pady=(4, 8))
        service = self.evidence_store.get("service_recorded", {})
        for label, key in (("Port", "port"), ("State", "state"), ("Service", "service"), ("Version", "version")):
            row = tk.Frame(rec, bg="#2A1608")
            row.pack(fill="x", pady=1)
            tk.Label(row, text=label, width=12, anchor="w", bg="#2A1608", fg=config.COLOR_ORANGE, font=(FONT, 10, "bold")).pack(side="left")
            tk.Label(row, text=str(service.get(key, "")), anchor="w", bg="#2A1608", fg=config.COLOR_TEXT, font=(FONT, 12, "bold")).pack(side="left")
        self._sync_live_buttons()

    def _page_accounts(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Account Audit",
            "Imported and manually entered account observations. This page does not dump credentials and does not attempt a login.",
        )
        self._source_pill(parent, "IMPORTED EVIDENCE")
        self._callout(parent, "WILDCARD HOST", config.WILDCARD_EXPLANATION, config.COLOR_ORANGE).pack(fill="x", pady=(0, 8))
        self._callout(parent, "PASSWORD FIELD", config.PASSWORD_CAVEAT, config.COLOR_YELLOW).pack(fill="x", pady=(0, 8))
        self.account_tree = self._make_tree(
            parent,
            [
                ("username", "Username", 180),
                ("host", "Host", 160),
                ("observation", "Password Field Observation", 280),
                ("risk", "Risk", 100),
                ("source", "Source", 180),
            ],
            height=6,
        )
        self.account_tree.bind("<<TreeviewSelect>>", self._on_account_select)
        self.account_note = tk.StringVar(value="Select an account to read the recorded note.")
        tk.Label(parent, textvariable=self.account_note, bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 10), wraplength=900, justify="left").pack(fill="x", pady=(0, 8))

        tk.Label(parent, text="ADD A MANUAL OBSERVATION", bg=config.COLOR_BG, fg=config.COLOR_MANUAL, font=(FONT, 10, "bold")).pack(anchor="w", pady=(8, 2))
        self.manual_user = tk.StringVar()
        self.manual_host = tk.StringVar()
        self.manual_observation = tk.StringVar()
        self._labeled_entry(parent, "Username", self.manual_user)
        self._labeled_entry(parent, "Host", self.manual_host)
        self._labeled_entry(parent, "Password field observation (a note, not a password)", self.manual_observation)
        self._button(parent, "Analyse and save manual observation", self.save_manual_account, "primary").pack(anchor="w", pady=8)
        tk.Label(parent, textvariable=self.analysis_var, bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 10), wraplength=900, justify="left").pack(fill="x")

    def _page_privileges(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Privilege Audit",
            "Recorded GRANT statements from the lab. This page does not change privileges on the server.",
        )
        self._source_pill(parent, "IMPORTED EVIDENCE")
        for grant in self.evidence_store.get("privileges", []):
            accent = config.COLOR_CRITICAL if grant.get("severity_label") == "CRITICAL" else config.COLOR_ORANGE
            frame = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=accent, highlightthickness=1)
            frame.pack(fill="x", pady=(0, 8))
            head = tk.Frame(frame, bg=config.COLOR_CARD)
            head.pack(fill="x", padx=12, pady=(8, 4))
            tk.Label(head, text=grant.get("account", ""), bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 13, "bold")).pack(side="left")
            tk.Label(
                head,
                text=f"  {grant.get('severity_label', '')}  ·  {grant.get('related_finding', '')}",
                bg=config.COLOR_CARD,
                fg=accent,
                font=(FONT, 11, "bold"),
            ).pack(side="left")
            self._mono_block(frame, grant.get("statement", ""), height=2)
            tk.Label(
                frame,
                text=grant.get("analysis", ""),
                bg=config.COLOR_CARD,
                fg=config.COLOR_TEXT,
                font=(FONT, 10),
                wraplength=880,
                justify="left",
            ).pack(fill="x", padx=12, pady=(0, 10))

        tk.Label(parent, text="WHAT EACH PART MEANS", bg=config.COLOR_BG, fg=config.COLOR_ACCENT, font=(FONT, 10, "bold")).pack(anchor="w", pady=(6, 4))
        for term, meaning in config.PRIVILEGE_PARTS:
            row = tk.Frame(parent, bg=config.COLOR_BG)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=term, bg=config.COLOR_BG, fg=config.COLOR_ACCENT, font=(MONO, 10, "bold"), width=24, anchor="w").pack(side="left")
            tk.Label(row, text=meaning, bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 10), anchor="w").pack(side="left", fill="x", expand=True)
        self._callout(
            parent,
            "CRITICAL  ·  guest@% + ALL PRIVILEGES + GRANT OPTION",
            config.GUEST_EXPLANATION,
            config.COLOR_CRITICAL,
        ).pack(fill="x", pady=(10, 4))

    def _page_configuration(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Configuration Audit",
            "Recorded listener and bind-address observations. This page does not edit the server configuration.",
        )
        self._source_pill(parent, "IMPORTED EVIDENCE")
        configuration = self.evidence_store.get("configuration", {})
        grid = tk.Frame(parent, bg=config.COLOR_BG)
        grid.pack(fill="x", pady=(0, 8))
        for index, (title, value) in enumerate((("Listener", configuration.get("listener", "")), ("Configuration", configuration.get("bind_address", "")))):
            card = tk.Frame(grid, bg=config.COLOR_CARD, highlightbackground=config.COLOR_ORANGE, highlightthickness=1)
            card.grid(row=0, column=index, sticky="nsew", padx=6)
            grid.grid_columnconfigure(index, weight=1)
            tk.Label(card, text=title.upper(), bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 8, "bold")).pack(anchor="w", padx=12, pady=(10, 2))
            tk.Label(card, text=str(value), bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(MONO, 14, "bold")).pack(anchor="w", padx=12, pady=(0, 12))
        self._callout(parent, "WHAT 0.0.0.0 MEANS", config.BIND_EXPLANATION, config.COLOR_ACCENT).pack(fill="x", pady=(4, 8))
        self._callout(parent, "WHAT IT DOES NOT DECIDE BY ITSELF", config.BIND_LIMITATION, config.COLOR_YELLOW).pack(fill="x", pady=(0, 8))
        self._callout(
            parent,
            "RISK  ·  HIGH  ·  F-05",
            f"{configuration.get('risk', '')}\n\nRecommended state: {configuration.get('recommended', '')}",
            config.COLOR_ORANGE,
        ).pack(fill="x")

    def _page_validation(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Safe Validation",
            "What the lab session validated without destructive SQL. This prototype cannot run INSERT, UPDATE, DELETE, DROP, or ALTER.",
        )
        validation = self.evidence_store.get("validation", {})
        self._source_pill(parent, "IMPORTED EVIDENCE")
        tk.Label(parent, text=validation.get("label", "READ-ONLY VALIDATION"), bg=config.COLOR_BG, fg=config.COLOR_GREEN, font=(FONT, 12, "bold")).pack(anchor="w")
        grid = tk.Frame(parent, bg=config.COLOR_BG)
        grid.pack(fill="x", pady=8)
        facts = [
            ("Remote client", f"{validation.get('remote_client', '')}\n{validation.get('remote_client_ip', '')}"),
            ("Target", str(validation.get("target_ip", ""))),
            ("Account", str(validation.get("account", ""))),
        ]
        for index, (title, value) in enumerate(facts):
            card = tk.Frame(grid, bg=config.COLOR_CARD, highlightbackground=config.COLOR_BORDER, highlightthickness=1)
            card.grid(row=0, column=index, sticky="nsew", padx=4)
            grid.grid_columnconfigure(index, weight=1)
            tk.Label(card, text=title.upper(), bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 8, "bold")).pack(anchor="w", padx=10, pady=(8, 2))
            tk.Label(card, text=value, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 12, "bold"), justify="left").pack(anchor="w", padx=10, pady=(0, 10))

        identity = tk.Frame(parent, bg=config.COLOR_BG)
        identity.pack(fill="x", pady=(4, 8))
        for index, (title, value, meaning) in enumerate(
            (
                ("USER()", validation.get("user_function", ""), validation.get("user_explanation", "")),
                ("CURRENT_USER()", validation.get("current_user_function", ""), validation.get("current_user_explanation", "")),
            )
        ):
            card = tk.Frame(identity, bg=config.COLOR_CARD, highlightbackground=config.COLOR_ACCENT, highlightthickness=1)
            card.grid(row=0, column=index, sticky="nsew", padx=4)
            identity.grid_columnconfigure(index, weight=1)
            tk.Label(card, text=title, bg=config.COLOR_CARD, fg=config.COLOR_ACCENT, font=(MONO, 11, "bold")).pack(anchor="w", padx=10, pady=(8, 2))
            tk.Label(card, text=str(value), bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 14, "bold")).pack(anchor="w", padx=10)
            tk.Label(card, text=str(meaning), bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 10), wraplength=400, justify="left").pack(anchor="w", padx=10, pady=(2, 10))

        tk.Label(parent, text="Database visibility", bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 11, "bold")).pack(anchor="w", pady=(6, 2))
        tk.Label(
            parent,
            text=", ".join(validation.get("databases", [])),
            bg=config.COLOR_BG,
            fg=config.COLOR_TEXT,
            font=(MONO, 11),
            wraplength=900,
            justify="left",
        ).pack(anchor="w")
        tk.Label(
            parent,
            text="DVWA tables observed: " + ", ".join(validation.get("dvwa_tables", [])),
            bg=config.COLOR_BG,
            fg=config.COLOR_TEXT,
            font=(FONT, 11),
        ).pack(anchor="w", pady=(6, 6))
        tk.Label(parent, text="Recorded safe query", bg=config.COLOR_BG, fg=config.COLOR_MUTED, font=(FONT, 9, "bold")).pack(anchor="w")
        self._mono_block(parent, validation.get("query", ""), height=4)
        tk.Label(parent, text=validation.get("query_result", ""), bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 11)).pack(anchor="w", pady=(0, 8))
        pills = tk.Frame(parent, bg=config.COLOR_BG)
        pills.pack(fill="x", pady=(0, 10))
        for action in validation.get("not_performed", []):
            tk.Label(pills, text=f"  {action}  ", bg="#052E1A", fg=config.COLOR_GREEN, font=(FONT, 10, "bold")).pack(side="left", padx=(0, 6))

        tls = self.evidence_store.get("tls", {})
        tls_box = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=config.COLOR_YELLOW, highlightthickness=1)
        tls_box.pack(fill="x", pady=(8, 4))
        wrap = tk.Frame(tls_box, bg=config.COLOR_CARD)
        wrap.pack(fill="x", padx=12, pady=10)
        tk.Label(wrap, text="TLS OBSERVATION", bg=config.COLOR_CARD, fg=config.COLOR_YELLOW, font=(FONT, 10, "bold")).pack(anchor="w")
        tk.Label(wrap, text=tls.get("summary", ""), bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 11, "bold")).pack(anchor="w", pady=(4, 2))
        self._mono_block(wrap, tls.get("error", ""), height=2)
        tk.Label(
            wrap,
            text=f"Recorded lab compatibility option: {tls.get('compatibility_option', '')}",
            bg=config.COLOR_CARD,
            fg=config.COLOR_TEXT,
            font=(MONO, 11),
        ).pack(anchor="w", pady=(0, 6))
        tk.Label(wrap, text=tls.get("warning", ""), bg=config.COLOR_CARD, fg=config.COLOR_ORANGE, font=(FONT, 10, "bold"), wraplength=860, justify="left").pack(anchor="w")
        tk.Label(wrap, text=tls.get("limit", ""), bg=config.COLOR_CARD, fg=config.COLOR_MUTED, font=(FONT, 10), wraplength=860, justify="left").pack(anchor="w", pady=(4, 2))
        tk.Label(wrap, text=tls.get("recommendation", ""), bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 10), wraplength=860, justify="left").pack(anchor="w")

    def _page_risk(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Risk Dashboard",
            "A fixed rule list for the six recorded findings. This is not an AI score and it does not calculate CVSS.",
        )
        counts = tk.Frame(parent, bg=config.COLOR_BG)
        counts.pack(fill="x", pady=(0, 8))
        self.risk_count_labels: dict[str, tk.StringVar] = {}
        for index, (name, color) in enumerate((("CRITICAL", config.COLOR_CRITICAL), ("HIGH", config.COLOR_ORANGE), ("MEDIUM", config.COLOR_YELLOW))):
            var = tk.StringVar(value="0")
            self.risk_count_labels[name] = var
            card = tk.Frame(counts, bg=config.COLOR_CARD, highlightbackground=color, highlightthickness=1)
            card.grid(row=0, column=index, sticky="nsew", padx=4)
            counts.grid_columnconfigure(index, weight=1)
            tk.Label(card, text=name, bg=config.COLOR_CARD, fg=color, font=(FONT, 10, "bold")).pack(anchor="w", padx=12, pady=(8, 0))
            tk.Label(card, textvariable=var, bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 28, "bold")).pack(anchor="w", padx=12, pady=(0, 8))
        tk.Label(parent, text=config.OVERALL_ASSESSMENT, bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 11, "bold"), wraplength=900, justify="left").pack(anchor="w", pady=(4, 2))
        tk.Label(parent, text=config.COMPROMISE_STATEMENT, bg=config.COLOR_BG, fg=config.COLOR_MUTED, font=(FONT, 10), wraplength=900, justify="left").pack(anchor="w", pady=(0, 8))

        filters = tk.Frame(parent, bg=config.COLOR_BG)
        filters.pack(fill="x", pady=(0, 6))
        for name in ("ALL", "CRITICAL", "HIGH", "MEDIUM"):
            self._button(filters, name, lambda selected=name: self._fill_findings(selected), "ghost").pack(side="left", padx=(0, 6))
        self.finding_tree = self._make_tree(
            parent,
            [
                ("id", "Finding ID", 80),
                ("title", "Title", 360),
                ("severity", "Severity", 110),
                ("affected", "Affected Asset", 320),
            ],
            height=7,
        )
        self.finding_tree.bind("<<TreeviewSelect>>", self._on_finding_select)
        self.finding_detail = tk.Text(
            parent,
            height=12,
            bg=config.COLOR_CARD,
            fg=config.COLOR_TEXT,
            font=(FONT, 10),
            relief="flat",
            wrap="word",
            padx=10,
            pady=8,
            highlightthickness=1,
            highlightbackground=config.COLOR_BORDER,
        )
        self.finding_detail.pack(fill="x", pady=(4, 8))
        self.finding_detail.configure(state="disabled")
        tk.Label(parent, text="TRANSPARENT RULES", bg=config.COLOR_BG, fg=config.COLOR_ACCENT, font=(FONT, 10, "bold")).pack(anchor="w")
        for rule in rules():
            note = f"  {rule['note']}" if rule.get("note") else ""
            tk.Label(
                parent,
                text=f"{rule['id']}  {rule['rule']}  →  {rule['severity']} ({rule['finding']}).{note}",
                bg=config.COLOR_BG,
                fg=config.COLOR_TEXT,
                font=(FONT, 10),
                anchor="w",
                justify="left",
                wraplength=900,
            ).pack(fill="x", pady=1)

    def _page_remediation(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Remediation",
            "Priority order for the recorded weaknesses. The recommended column is a target state, not a change this program has made.",
        )
        for item in self.findings_store.get("remediation", []):
            frame = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=config.COLOR_BORDER, highlightthickness=1)
            frame.pack(fill="x", pady=4)
            tk.Label(
                frame,
                text=f"{item.get('order', '')}.  {item.get('title', '')}",
                bg=config.COLOR_CARD,
                fg=config.COLOR_TEXT,
                font=(FONT, 11, "bold"),
                anchor="w",
            ).pack(fill="x", padx=12, pady=(8, 2))
            tk.Label(frame, text="CURRENT STATE", bg=config.COLOR_CARD, fg=config.COLOR_ORANGE, font=(FONT, 8, "bold")).pack(anchor="w", padx=12)
            tk.Label(frame, text=item.get("current", ""), bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 10), wraplength=860, justify="left").pack(anchor="w", padx=12)
            tk.Label(frame, text="↓  RECOMMENDED STATE", bg=config.COLOR_CARD, fg=config.COLOR_GREEN, font=(FONT, 8, "bold")).pack(anchor="w", padx=12, pady=(4, 0))
            tk.Label(frame, text=item.get("recommended", ""), bg=config.COLOR_CARD, fg=config.COLOR_TEXT, font=(FONT, 10), wraplength=860, justify="left").pack(anchor="w", padx=12, pady=(0, 8))

        tk.Label(parent, text="BEFORE VS AFTER", bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 14, "bold")).pack(anchor="w", pady=(12, 6))
        columns = tk.Frame(parent, bg=config.COLOR_BG)
        columns.pack(fill="x")
        before = tk.Frame(columns, bg="#3F1018", highlightbackground=config.COLOR_CRITICAL, highlightthickness=1)
        before.pack(side="left", fill="both", expand=True, padx=(0, 6))
        tk.Label(before, text="BEFORE / OBSERVED", bg="#3F1018", fg=config.COLOR_CRITICAL, font=(FONT, 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        for item in self.findings_store.get("before", []):
            tk.Label(before, text=f"•  {item}", bg="#3F1018", fg=config.COLOR_TEXT, font=(FONT, 10), anchor="w").pack(fill="x", padx=12)
        tk.Label(before, text="", bg="#3F1018").pack(pady=4)
        after = tk.Frame(columns, bg="#052E1A", highlightbackground=config.COLOR_GREEN, highlightthickness=1)
        after.pack(side="left", fill="both", expand=True, padx=(6, 0))
        tk.Label(after, text="AFTER / RECOMMENDED", bg="#052E1A", fg=config.COLOR_GREEN, font=(FONT, 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        for item in self.findings_store.get("after", []):
            tk.Label(after, text=f"•  {item}", bg="#052E1A", fg=config.COLOR_TEXT, font=(FONT, 10), anchor="w").pack(fill="x", padx=12)
        tk.Label(after, text="", bg="#052E1A").pack(pady=4)
        self._callout(parent, "RECOMMENDED SECURE CONFIGURATION", config.AFTER_DISCLAIMER, config.COLOR_YELLOW).pack(fill="x", pady=(8, 4))

    def _page_evidence(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Evidence Register",
            "Recorded lab evidence is imported or manually observed. A row becomes a LIVE CHECK only after you save output from a button on Service Discovery.",
        )
        self.evidence_tree = self._make_tree(
            parent,
            [
                ("id", "Evidence ID", 80),
                ("when", "Date/Time", 210),
                ("etype", "Evidence Type", 170),
                ("check", "Check", 220),
                ("linked", "Linked Finding", 110),
            ],
            height=9,
        )
        self.evidence_tree.bind("<<TreeviewSelect>>", self._on_evidence_select)
        self.evidence_detail = tk.Text(
            parent,
            height=7,
            bg=config.COLOR_CARD,
            fg=config.COLOR_TEXT,
            font=(FONT, 10),
            relief="flat",
            wrap="word",
            padx=10,
            pady=8,
        )
        self.evidence_detail.pack(fill="x", pady=(0, 8))
        self.evidence_detail.configure(state="disabled")

        tk.Label(parent, text="SAVE ADDITIONAL EVIDENCE", bg=config.COLOR_BG, fg=config.COLOR_ACCENT, font=(FONT, 10, "bold")).pack(anchor="w")
        self.new_check = tk.StringVar()
        self.new_summary = tk.StringVar()
        self.new_type = tk.StringVar(value="MANUAL OBSERVATION")
        self.new_link = tk.StringVar(value="—")
        self.new_screenshot = tk.StringVar(value="")
        self._labeled_entry(parent, "Check", self.new_check)
        self._labeled_entry(parent, "Result summary", self.new_summary)
        tk.Label(parent, text="Evidence type", bg=config.COLOR_BG, fg=config.COLOR_MUTED, font=(FONT, 9, "bold")).pack(anchor="w", pady=(8, 2))
        manual_types = tuple(item for item in config.EVIDENCE_TYPES if item != "LIVE CHECK")
        type_box = ttk.Combobox(parent, textvariable=self.new_type, values=manual_types, state="readonly")
        type_box.pack(fill="x")
        tk.Label(parent, text="Linked finding", bg=config.COLOR_BG, fg=config.COLOR_MUTED, font=(FONT, 9, "bold")).pack(anchor="w", pady=(8, 2))
        links = ["—", "F-01", "F-02", "F-03", "F-04", "F-05", "F-06"]
        ttk.Combobox(parent, textvariable=self.new_link, values=links, state="readonly").pack(fill="x")
        shot_row = tk.Frame(parent, bg=config.COLOR_BG)
        shot_row.pack(fill="x", pady=(8, 0))
        self._button(shot_row, "Attach screenshot path", self.choose_screenshot, "ghost").pack(side="left")
        tk.Label(shot_row, textvariable=self.new_screenshot, bg=config.COLOR_BG, fg=config.COLOR_MUTED, font=(FONT, 9)).pack(side="left", padx=8)
        tk.Label(
            parent,
            text="The file is referenced only. The dashboard does not open it for editing or change the image.",
            bg=config.COLOR_BG,
            fg=config.COLOR_MUTED,
            font=(FONT, 9),
        ).pack(anchor="w", pady=(4, 4))
        self._button(parent, "Save evidence row", self.save_evidence_form, "ok").pack(anchor="w", pady=(4, 8))
        self._button(parent, "Restore recorded evidence register", self.restore_recorded_evidence, "ghost").pack(anchor="w")

    def _page_report(self, parent: tk.Frame) -> None:
        self._heading(
            parent,
            "Generate Report",
            "Writes a local TXT report, an HTML report, and CSV exports of findings and evidence. No cloud service is used.",
        )
        row = tk.Frame(parent, bg=config.COLOR_BG)
        row.pack(fill="x", pady=(0, 8))
        self._button(row, "Generate TXT, HTML, and CSV", self.generate_report, "primary").pack(side="left", padx=(0, 6))
        self._button(row, "Open report folder", self.open_report_folder, "ghost").pack(side="left")
        tk.Label(parent, textvariable=self.report_status_var, bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 10), wraplength=900, justify="left").pack(anchor="w", pady=(4, 8))
        self.report_preview = tk.Text(
            parent,
            height=24,
            bg="#07111E",
            fg=config.COLOR_TEXT,
            font=(MONO, 9),
            relief="flat",
            wrap="word",
            padx=10,
            pady=8,
        )
        self.report_preview.pack(fill="both", expand=True)
        self.report_preview.insert("1.0", "The text report preview will appear here after generation.")
        self.report_preview.configure(state="disabled")

    def _page_about(self, parent: tk.Frame) -> None:
        self._heading(parent, "About Project", "Database Server Exposure and Configuration Assessment")
        about_lines = [
            "Ethical Hacking and Penetration Testing",
            "B.Tech CSE (Cyber Security & Forensics), Semester V",
            "Group 10",
            "Faculty: Rahul Kumar",
        ]
        for line in about_lines:
            tk.Label(parent, text=line, bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 12), anchor="w").pack(fill="x")
        tk.Label(parent, text="Team", bg=config.COLOR_BG, fg=config.COLOR_ACCENT, font=(FONT, 12, "bold")).pack(anchor="w", pady=(12, 4))
        for member in config.TEAM:
            frame = tk.Frame(parent, bg=config.COLOR_CARD, highlightbackground=config.COLOR_BORDER, highlightthickness=1)
            frame.pack(fill="x", pady=3)
            tk.Label(
                frame,
                text=f"{member['name']}  –  {member['roll']}",
                bg=config.COLOR_CARD,
                fg=config.COLOR_TEXT,
                font=(FONT, 11, "bold"),
                anchor="w",
            ).pack(fill="x", padx=12, pady=(8, 0))
            tk.Label(
                frame,
                text=member["contribution"],
                bg=config.COLOR_CARD,
                fg=config.COLOR_MUTED,
                font=(FONT, 10),
                anchor="w",
                wraplength=860,
                justify="left",
            ).pack(fill="x", padx=12, pady=(0, 8))
        self._callout(
            parent,
            "EVIDENCE STANDARD",
            "This prototype organises and demonstrates a controlled database security assessment. "
            "Technical findings must be supported by evidence collected from an authorised training environment.",
            config.COLOR_ACCENT,
        ).pack(fill="x", pady=(10, 8))
        tk.Label(parent, text="Classroom demonstration (about 5–7 minutes)", bg=config.COLOR_BG, fg=config.COLOR_ACCENT, font=(FONT, 11, "bold")).pack(anchor="w")
        steps = [
            "Open the prototype and show the dashboard workflow.",
            "Open Target & Scope and read the approved lab profile.",
            "Tick the authorisation checkbox.",
            "Show the target IP 192.168.227.128.",
            "On Service Discovery, run the TCP/3306 reachability check.",
            "If Nmap is installed, run the approved service check.",
            "Show the recorded MySQL version. It is labelled recorded evidence.",
            "Open Account Audit and show root@% and guest@%.",
            "Open Privilege Audit and highlight guest ALL PRIVILEGES + GRANT OPTION.",
            "Open Configuration Audit and show the 0.0.0.0 listener and bind setting.",
            "Open Safe Validation and show the recorded session and dummy-data note.",
            "Open Risk Dashboard and show Critical 1, High 4, Medium 1.",
            "Open Remediation and the before/after comparison.",
            "Generate the assessment report.",
        ]
        for index, step in enumerate(steps, start=1):
            tk.Label(parent, text=f"{index}.  {step}", bg=config.COLOR_BG, fg=config.COLOR_TEXT, font=(FONT, 10), anchor="w").pack(fill="x")
        tk.Label(
            parent,
            text="If the lab network is down, use DEMO MODE. The recorded workflow remains visible and is never labelled as a live scan.",
            bg=config.COLOR_BG,
            fg=config.COLOR_YELLOW,
            font=(FONT, 10, "bold"),
            wraplength=900,
            justify="left",
        ).pack(anchor="w", pady=(8, 4))

    # ------------------------------------------------------------------
    # Refresh
    # ------------------------------------------------------------------

    def _update_cards(self) -> None:
        counts = count_by_severity(self.findings_store.get("findings", []))
        self.card_vars["target"].set(str(self.vars["target_name"].get() or self.profile.get("target_name", "")))
        self.card_vars["target_sub"].set(self.vars["target_ip"].get())
        self.card_vars["database"].set(str(self.profile.get("database", "MySQL")))
        self.card_vars["database_sub"].set(str(self.profile.get("recorded_version", "")))
        self.card_vars["port"].set("3306/tcp")
        live_port = next((item for item in reversed(self.live_results) if item.get("kind") == "TCP/3306"), None)
        if live_port:
            self.card_vars["port_sub"].set(f"Recorded: OPEN\nLive: {live_port.get('state', '')}")
        else:
            self.card_vars["port_sub"].set("Recorded: OPEN\nLive: not run")
        self.card_vars["critical"].set(str(counts["CRITICAL"]))
        self.card_vars["high"].set(str(counts["HIGH"]))
        self.card_vars["medium"].set(str(counts["MEDIUM"]))
        if profile_differs_from_recording({"target_ip": self.vars["target_ip"].get()}):
            self.mismatch_var.set(
                "The target IP no longer matches the recorded lab profile "
                f"({config.RECORDED_TARGET_IP}). Recorded findings stay attached to the "
                "22 November 2026 session. They are not live results for the edited address."
            )
        else:
            self.mismatch_var.set("")
        fact_values = [
            str(self.profile.get("project", "")),
            f"{self.vars['target_name'].get()}\n{self.vars['target_ip'].get()}",
            f"{self.vars['testing_machine'].get()}\n{self.vars['tester_ip'].get()}",
            str(self.profile.get("database", "")),
            str(self.profile.get("status", "")),
            str(self.profile.get("label", "")),
        ]
        for widget, value in zip(self.fact_value_widgets, fact_values):
            widget.configure(text=value)
        if hasattr(self, "risk_count_labels"):
            for name in ("CRITICAL", "HIGH", "MEDIUM"):
                self.risk_count_labels[name].set(str(counts[name]))

    def _fill_dynamic_tables(self) -> None:
        self._fill_accounts()
        self._fill_evidence()
        self._fill_findings("ALL")

    def _fill_accounts(self) -> None:
        tree = getattr(self, "account_tree", None)
        if tree is None:
            return
        tree.delete(*tree.get_children())
        for index, row in enumerate(self.evidence_store.get("accounts", [])):
            tree.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    row.get("username", ""),
                    row.get("host", ""),
                    row.get("password_observation", ""),
                    row.get("risk", ""),
                    row.get("source", ""),
                ),
                tags=(str(row.get("risk", "")),),
            )

    def _fill_evidence(self) -> None:
        tree = getattr(self, "evidence_tree", None)
        if tree is None:
            return
        tree.delete(*tree.get_children())
        for row in self.evidence_store.get("register", []):
            tree.insert(
                "",
                "end",
                iid=row.get("id", ""),
                values=(
                    row.get("id", ""),
                    row.get("datetime", ""),
                    row.get("evidence_type", ""),
                    row.get("check", ""),
                    row.get("linked_finding", ""),
                ),
            )

    def _fill_findings(self, severity: str = "ALL") -> None:
        tree = getattr(self, "finding_tree", None)
        if tree is None:
            return
        tree.delete(*tree.get_children())
        for finding in filter_findings(self.findings_store.get("findings", []), severity):
            tree.insert(
                "",
                "end",
                iid=finding.get("id", ""),
                values=(
                    finding.get("id", ""),
                    finding.get("title", ""),
                    finding.get("severity", ""),
                    finding.get("affected", ""),
                ),
                tags=(finding.get("severity", ""),),
            )
        self._update_cards()

    def _set_text(self, widget: tk.Text, content: str) -> None:
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def _on_account_select(self, _event: object) -> None:
        selected = self.account_tree.selection()
        if not selected:
            return
        row = self.evidence_store.get("accounts", [])[int(selected[0])]
        self.account_note.set(row.get("note", ""))

    def _on_evidence_select(self, _event: object) -> None:
        selected = self.evidence_tree.selection()
        if not selected:
            return
        evidence_id = selected[0]
        row = next((item for item in self.evidence_store.get("register", []) if item.get("id") == evidence_id), None)
        if row is None:
            return
        screenshot = row.get("screenshot") or "(none)"
        self._set_text(
            self.evidence_detail,
            "\n".join(
                [
                    f"Evidence ID: {row.get('id', '')}",
                    f"Date/Time: {row.get('datetime', '')}",
                    f"Source: {row.get('source', '')}",
                    f"Target: {row.get('target', '')}",
                    f"Check: {row.get('check', '')}",
                    f"Evidence type: {row.get('evidence_type', '')}",
                    f"Linked finding: {row.get('linked_finding', '')}",
                    f"Screenshot path: {screenshot}",
                    "",
                    row.get("result", ""),
                ]
            ),
        )

    def _on_finding_select(self, _event: object) -> None:
        selected = self.finding_tree.selection()
        if not selected:
            return
        finding = next((item for item in self.findings_store.get("findings", []) if item.get("id") == selected[0]), None)
        if finding is None:
            return
        self._set_text(
            self.finding_detail,
            "\n".join(
                [
                    f"Finding ID: {finding.get('id', '')}",
                    f"Title: {finding.get('title', '')}",
                    f"Affected asset: {finding.get('affected', '')}",
                    f"Severity: {finding.get('severity', '')}",
                    f"Source: {finding.get('source', '')}",
                    f"Evidence: {finding.get('evidence', '')}",
                    f"Description: {finding.get('description', '')}",
                    f"Impact: {finding.get('impact', '')}",
                    f"Recommendation: {finding.get('recommendation', '')}",
                    f"Verification method: {finding.get('verification', '')}",
                ]
            ),
        )

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def activate_demo_mode(self) -> None:
        self._load_stores()
        self.demo_mode = True
        self._apply_profile_to_vars()
        self._fill_dynamic_tables()
        self.banner_var.set(config.DEMO_BANNER)
        self.banner.configure(bg="#7C2D12", fg="#FFEDD5")
        self.demo_button.configure(text="DEMO MODE ON", bg="#166534", fg="#F0FDF4")
        self.nmap_status_var.set(nmap_status_message())
        self.show_page("dashboard")
        self.log("Demo Mode loaded", config.RECORDED_BANNER)

    def _on_scope_toggle(self) -> None:
        self._sync_live_buttons()
        if self.scope_var.get():
            problems = validate_profile_fields(self._form_profile())
            if problems:
                self.scope_var.set(False)
                self._sync_live_buttons()
                self.set_status(problems[0])
                self.log("Scope confirmation refused", problems[0])
                return
            self.log("Scope confirmed", f"{self.vars['target_name'].get()} {self.vars['target_ip'].get()}")
        else:
            self.log("Scope confirmation cleared", "Live checks locked.")

    def _sync_live_buttons(self) -> None:
        state = "normal" if self.scope_var.get() and not self.busy else "disabled"
        for button in self.live_buttons:
            button.configure(state=state)

    def _form_profile(self) -> dict[str, str]:
        return {key: variable.get().strip() for key, variable in self.vars.items()}

    def save_profile(self) -> None:
        fields = self._form_profile()
        problems = validate_profile_fields(fields)
        if problems:
            self.set_status(problems[0])
            self.log("Profile not saved", problems[0])
            return
        updated = dict(self.profile)
        updated.update(fields)
        original_name = config.default_profile()["target_name"]
        if fields["target_ip"] != config.RECORDED_TARGET_IP or fields["target_name"] != original_name:
            updated["label"] = "Edited lab profile (operator entry)"
        else:
            updated["label"] = "Approved Lab Demo Profile"
        error = save_json_file(config.PROFILE_PATH, updated)
        if error:
            self.set_status(error)
            self.log("Profile save failed", error)
            return
        self.profile = updated
        self._update_cards()
        self.log("Lab profile saved", f"{updated['label']}: {updated['target_ip']}")

    def _scope_ready(self) -> tuple[bool, str]:
        if not self.scope_var.get():
            return False, "Confirm the authorised lab on Target & Scope before a live check."
        ip = self.vars["target_ip"].get().strip()
        ok, message = validate_lab_target(ip)
        if not ok:
            return False, message
        return True, ip

    def _refresh_command_preview(self) -> None:
        ip = self.vars["target_ip"].get().strip() or "<target>"
        self.service_cmd_var.set(format_command(service_version_command(ip)))
        self.mysql_cmd_var.set(format_command(mysql_info_command(ip)))

    def start_port_check(self) -> None:
        ready, detail = self._scope_ready()
        if not ready:
            self.port_state_var.set("LOCKED")
            self.port_detail_var.set(detail)
            self.log("Live check blocked", detail)
            return
        if self.busy:
            self.set_status("A check is already running.")
            return
        self.busy = True
        self._sync_live_buttons()
        self.port_state_var.set("CHECKING")
        self.port_detail_var.set("Waiting for the TCP handshake. The window stays open.")
        self.log("TCP/3306 check started", detail)
        worker = threading.Thread(target=self._port_worker, args=(detail,), daemon=True)
        worker.start()

    def _port_worker(self, ip: str) -> None:
        try:
            result = check_tcp_port(ip)
        except Exception as exc:  # defensive UI boundary; the check already handles OS errors
            result = {
                "source": "LIVE CHECK",
                "state": "ERROR",
                "detail": f"The reachability check stopped ({exc.__class__.__name__}).",
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "target_ip": ip,
            }
        self.root.after(0, lambda: self._show_port_result(result))

    def _show_port_result(self, result: dict[str, Any]) -> None:
        self.busy = False
        self._sync_live_buttons()
        self.port_state_var.set(str(result.get("state", "")))
        self.port_detail_var.set(
            f"{result.get('target_ip', '')}   TCP/3306   {result.get('state', '')}\n"
            f"{result.get('timestamp', '')}\n{result.get('detail', '')}"
        )
        self.live_results.append(
            {
                "kind": "TCP/3306",
                "source": "LIVE CHECK",
                "timestamp": result.get("timestamp", ""),
                "state": result.get("state", ""),
                "detail": result.get("detail", ""),
                "command": "",
                "output": "",
                "target_ip": result.get("target_ip", ""),
            }
        )
        self._update_cards()
        self.log("TCP/3306 check finished", f"{result.get('state', '')} — live result, not recorded evidence")

    def start_nmap(self, kind: str) -> None:
        ready, detail = self._scope_ready()
        if not ready:
            self.log("Nmap check blocked", detail)
            self.set_status(detail)
            return
        if self.busy:
            self.set_status("A check is already running.")
            return
        ip = detail
        command = service_version_command(ip) if kind == "service" else mysql_info_command(ip)
        if not command_is_approved(command, ip):
            self.log("Nmap check refused", "Command was not on the approved list.")
            return
        shown = format_command(command)
        agreed = messagebox.askyesno(
            "Run approved check",
            "Run this exact command with the shell disabled?\n\n"
            f"{shown}\n\n"
            "Only this approved information check will run.",
        )
        if not agreed:
            self.log("Nmap check cancelled", shown)
            return
        self.busy = True
        self._sync_live_buttons()
        self._set_text(self.output_text, f"Running:\n{shown}\n\nPlease wait. The command cannot be edited.")
        self.log("Approved Nmap check started", shown)
        worker = threading.Thread(target=self._nmap_worker, args=(command, ip, kind), daemon=True)
        worker.start()

    def _nmap_worker(self, command: list[str], ip: str, kind: str) -> None:
        try:
            result = run_approved_nmap(command, ip)
        except Exception as exc:
            result = {
                "state": "ERROR",
                "detail": f"The Nmap check stopped ({exc.__class__.__name__}).",
                "stdout": "",
                "stderr": "",
                "command": format_command(command),
                "timestamp": datetime.now().isoformat(timespec="seconds"),
            }
        self.root.after(0, lambda: self._show_nmap_result(result, kind))

    def _show_nmap_result(self, result: dict[str, Any], kind: str) -> None:
        self.busy = False
        self._sync_live_buttons()
        output = "\n".join(
            part
            for part in (
                result.get("detail", ""),
                f"Command: {result.get('command', '')}",
                f"Resolved program: {result.get('resolved_program', '')}",
                f"Exit code: {result.get('return_code', '')}",
                "",
                "STDOUT",
                result.get("stdout", ""),
                "",
                "STDERR",
                result.get("stderr", ""),
            )
        )
        self._set_text(self.output_text, output.strip() + "\n")
        self.live_results.append(
            {
                "kind": "Nmap service check" if kind == "service" else "Nmap mysql-info",
                "source": "LIVE CHECK",
                "timestamp": result.get("timestamp", ""),
                "state": result.get("state", ""),
                "detail": result.get("detail", ""),
                "command": result.get("command", ""),
                "output": f"{result.get('stdout', '')}\n{result.get('stderr', '')}".strip(),
                "target_ip": result.get("target_ip", self.vars["target_ip"].get().strip()),
            }
        )
        self.nmap_status_var.set(nmap_status_message())
        self.log("Approved Nmap check finished", str(result.get("state", "")))

    def save_live_output(self) -> None:
        if not self.live_results:
            self.set_status("Run a live check before saving output.")
            return
        latest = self.live_results[-1]
        output = latest.get("output") or latest.get("detail") or ""
        if not str(output).strip() and not str(latest.get("detail", "")).strip():
            self.set_status("There is no live output to save.")
            return
        summary = str(output).strip() or str(latest.get("detail", "")).strip()
        if latest.get("kind") == "TCP/3306":
            summary = f"{latest.get('target_ip', '')} TCP/3306 {latest.get('state', '')}. {latest.get('detail', '')}"
        self._append_evidence(
            check=str(latest.get("kind", "Live check")),
            summary=summary[:4000],
            evidence_type="LIVE CHECK",
            linked="F-04" if "3306" in str(latest.get("kind", "")) or "Nmap" in str(latest.get("kind", "")) else "—",
            source="Live check in this application session",
        )
        self.log("Live output saved as evidence", latest.get("kind", ""))

    def save_manual_account(self) -> None:
        username = self.manual_user.get().strip()
        host = self.manual_host.get().strip()
        observation = self.manual_observation.get().strip()
        if not username or not host or not observation:
            self.analysis_var.set("Username, host, and an observation note are all required.")
            return
        if len(observation) > 300:
            self.analysis_var.set("Keep the observation note under 300 characters. Do not paste passwords.")
            return
        result = analyse_account(username, host, observation)
        flags = ", ".join(result["flags"]) if result["flags"] else "no recorded-rule flags"
        self.analysis_var.set(
            f"Analysis label: {result['suggested_severity']}. {flags}. {result['reason']} {result['disclaimer']}"
        )
        row = {
            "username": username,
            "host": host,
            "password_observation": observation,
            "risk": result["suggested_severity"],
            "source": "MANUAL OBSERVATION",
            "note": result["disclaimer"],
        }
        accounts = self.evidence_store.setdefault("accounts", [])
        accounts.append(row)
        saved = self._append_evidence(
            check=f"Manual account observation {username}@{host}",
            summary=f"{observation} Analysis label: {result['suggested_severity']}. This does not add a finding.",
            evidence_type="MANUAL OBSERVATION",
            linked="—",
            source="Operator entry in this session",
        )
        if not saved:
            accounts.pop()
            return
        self._fill_accounts()
        self.manual_user.set("")
        self.manual_host.set("")
        self.manual_observation.set("")
        self.log("Manual account observation saved", f"{username}@{host}")

    def choose_screenshot(self) -> None:
        selected = filedialog.askopenfilename(
            title="Select a supporting screenshot",
            filetypes=[("Images", "*.png *.jpg *.jpeg *.gif *.webp *.bmp"), ("All files", "*.*")],
        )
        if not selected:
            return
        if not Path(selected).is_file():
            self.set_status("That screenshot path was not found. Nothing was changed.")
            return
        self.new_screenshot.set(selected)
        self.log("Screenshot path selected", "Path stored only. The image was not modified.")

    def save_evidence_form(self) -> None:
        check = self.new_check.get().strip()
        summary = self.new_summary.get().strip()
        evidence_type = self.new_type.get().strip()
        if evidence_type not in config.EVIDENCE_TYPES:
            self.set_status("Choose a valid evidence type.")
            return
        if evidence_type == "LIVE CHECK":
            self.set_status("Use Service Discovery → Save this live output as evidence for a LIVE CHECK row.")
            return
        if not check or not summary:
            self.set_status("A check name and a result summary are required.")
            return
        screenshot = self.new_screenshot.get().strip()
        if screenshot and not Path(screenshot).is_file():
            self.set_status("The screenshot path does not exist. Remove it or choose the file again.")
            return
        self._append_evidence(
            check=check,
            summary=summary,
            evidence_type=evidence_type,
            linked=self.new_link.get().strip() or "—",
            source="Operator entry in this session",
            screenshot=screenshot,
        )
        self.new_check.set("")
        self.new_summary.set("")
        self.new_screenshot.set("")
        self.log("Evidence row saved", check)

    def _append_evidence(
        self,
        check: str,
        summary: str,
        evidence_type: str,
        linked: str,
        source: str,
        screenshot: str = "",
    ) -> bool:
        register = self.evidence_store.setdefault("register", [])
        row = {
            "id": next_evidence_id(register),
            "datetime": datetime.now().isoformat(timespec="seconds"),
            "source": source,
            "target": self.vars["target_ip"].get().strip(),
            "check": check,
            "result": summary,
            "linked_finding": linked or "—",
            "evidence_type": evidence_type,
            "screenshot": screenshot,
        }
        register.append(row)
        error = save_json_file(config.EVIDENCE_PATH, self.evidence_store)
        if error:
            register.pop()
            self.set_status(error)
            self.log("Evidence save failed", error)
            return False
        self._fill_evidence()
        self.set_status(f"Saved {row['id']} as {evidence_type}.")
        return True

    def restore_recorded_evidence(self) -> None:
        agreed = messagebox.askyesno(
            "Restore recorded evidence",
            "Replace accounts and the evidence register with the recorded lab set?\n\n"
            "Rows added in this session will be removed from the saved file.",
        )
        if not agreed:
            return
        self.evidence_store = config.default_evidence_store()
        error = save_json_file(config.EVIDENCE_PATH, self.evidence_store)
        if error:
            self.set_status(error)
            return
        self._fill_accounts()
        self._fill_evidence()
        self.log("Recorded evidence restored", "Session-added rows were replaced with the lab set.")

    def _report_context(self) -> dict[str, Any]:
        validation = dict(self.evidence_store.get("validation", {}))
        configuration = dict(self.evidence_store.get("configuration", {}))
        configuration["bind_explanation"] = config.BIND_EXPLANATION
        configuration["bind_limitation"] = config.BIND_LIMITATION
        return {
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "demo_mode": self.demo_mode,
            "scope_confirmed": bool(self.scope_var.get()),
            "profile": self.profile,
            "live_results": self.live_results,
            "service_recorded": self.evidence_store.get("service_recorded", {}),
            "accounts": self.evidence_store.get("accounts", []),
            "privileges": self.evidence_store.get("privileges", []),
            "privilege_parts": config.PRIVILEGE_PARTS,
            "configuration": configuration,
            "validation": validation,
            "tls": self.evidence_store.get("tls", {}),
            "findings": self.findings_store.get("findings", []),
            "remediation": self.findings_store.get("remediation", []),
            "before": self.findings_store.get("before", []),
            "after": self.findings_store.get("after", []),
            "overall": self.findings_store.get("overall", config.OVERALL_ASSESSMENT),
            "compromise_statement": self.findings_store.get("compromise_statement", config.COMPROMISE_STATEMENT),
            "evidence": self.evidence_store.get("register", []),
            "activity": self.activity,
            "wildcard_explanation": config.WILDCARD_EXPLANATION,
            "password_caveat": config.PASSWORD_CAVEAT,
        }

    def generate_report(self, open_after: bool = True) -> None:
        try:
            config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            paths = write_reports(config.REPORTS_DIR, self._report_context())
        except OSError:
            self.report_status_var.set("The report folder could not be written. Check folder permissions.")
            self.log("Report generation failed", "Permission or path error.")
            return
        except Exception as exc:
            self.report_status_var.set(f"The report could not be generated ({exc.__class__.__name__}).")
            self.log("Report generation failed", exc.__class__.__name__)
            return
        self.last_report_paths = paths
        preview = build_text_report(self._report_context())
        self._set_text(self.report_preview, preview)
        self.report_status_var.set(
            "Report written.\n"
            f"TXT: {paths['txt']}\nHTML: {paths['html']}\n"
            f"Findings CSV: {paths['findings_csv']}\nEvidence CSV: {paths['evidence_csv']}"
        )
        self.log("Report generated", paths["txt"].name)
        if not open_after:
            return
        try:
            if sys.platform == "win32":
                os.startfile(str(paths["html"]))  # type: ignore[attr-defined]
            else:
                opener = "open" if sys.platform == "darwin" else "xdg-open"
                subprocess.run([opener, str(paths["html"])], shell=False, check=False)
        except OSError:
            self.set_status("Report files were written. The HTML file could not be opened automatically.")

    def open_report_folder(self) -> None:
        try:
            config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)
            if sys.platform == "win32":
                os.startfile(str(config.REPORTS_DIR))  # type: ignore[attr-defined]
            else:
                opener = "open" if sys.platform == "darwin" else "xdg-open"
                subprocess.run([opener, str(config.REPORTS_DIR)], shell=False, check=False)
        except OSError:
            self.set_status("The reports folder could not be opened.")


def prepare_windows_dpi() -> None:
    """Ask Windows for sharper text before Tk is created. Failure is ignored."""
    if sys.platform != "win32":
        return
    try:
        from ctypes import windll

        windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        return
