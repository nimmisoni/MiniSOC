"""Log Monitoring & Analysis page."""
from __future__ import annotations

import os
import platform
from pathlib import Path
from tkinter import messagebox

from core.config import SAMPLE_LOGS_DIR
from gui.common import (COLORS, ChartPanel, DataTable, PageBase, StatCard, StatusDot, ask_directory, ask_open_file,
                        button, entry, label, option, panel)
from gui.compat import ctk

COMMON_LOGS = ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/apache2/access.log",
               "/var/log/nginx/access.log", "/var/log/ufw.log", "/var/log/fail2ban.log"]


class LogMonitorPage(PageBase):
    title = "Log Monitoring & Analysis"
    subtitle = "Watchdog real-time monitoring, brute force & attack pattern detection"
    refresh_ms = 2000

    def build(self):
        top = ctk.CTkFrame(self.body, fg_color=COLORS["panel"], corner_radius=10)
        top.pack(fill="x", pady=(0, 6))
        r = ctk.CTkFrame(top, fg_color="transparent")
        r.pack(fill="x", padx=10, pady=10)
        self.btn_start = button(r, "▶ Start Monitoring", self.start, "success", 150)
        self.btn_start.pack(side="left", padx=(2, 4))
        self.btn_stop = button(r, "■ Stop", self.stop, "danger", 80, state="disabled")
        self.btn_stop.pack(side="left", padx=4)
        button(r, "+ Add file", self.add_file, "primary", 100).pack(side="left", padx=(16, 4))
        button(r, "+ Add folder", self.add_folder, "primary", 110).pack(side="left", padx=4)
        button(r, "Add system logs", self.add_system, "secondary", 130).pack(side="left", padx=4)
        button(r, "Load demo logs", self.add_samples, "secondary", 130).pack(side="left", padx=4)
        button(r, "Analyze file now...", self.analyze_now, "secondary", 150).pack(side="left", padx=4)
        self.status = StatusDot(r, "Stopped", "#64748b")
        self.status.pack(side="left", padx=12)

        upper = ctk.CTkFrame(self.body, fg_color="transparent")
        upper.pack(fill="x")
        upper.grid_columnconfigure(0, weight=3)
        upper.grid_columnconfigure(1, weight=2)
        p = panel(upper)
        p.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        pb = ctk.CTkFrame(p, fg_color="transparent")
        pb.pack(fill="x", padx=8, pady=(6, 2))
        label(pb, "Monitored paths", 13, "bold").pack(side="left")
        button(pb, "Remove", self.remove, "danger", 80).pack(side="right", padx=2)
        button(pb, "Enable/Disable", self.toggle, "secondary", 120).pack(side="right", padx=2)
        button(pb, "Reset position", self.reset_pos, "secondary", 120).pack(side="right", padx=2)
        self.t_paths = DataTable(p, [("path", "Path", 330), ("enabled_s", "Enabled", 65), ("events_found", "Events", 60),
                                     ("last_checked", "Last checked", 130), ("error", "Status", 260)], height=5,
                                 severity_key=None)
        self.t_paths.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        stats = ctk.CTkFrame(upper, fg_color="transparent")
        stats.grid(row=0, column=1, sticky="nsew")
        self.cards = {}
        for i, (k, t, col) in enumerate([("total", "Log events", COLORS["accent"]),
                                         ("failed", "Failed logins", "#f97316"),
                                         ("bf", "Brute force", "#ef4444"), ("web", "Web attacks", "#eab308")]):
            card = StatCard(stats, t, "0", col)
            card.grid(row=i // 2, column=i % 2, sticky="nsew", padx=3, pady=3)
            stats.grid_columnconfigure(i % 2, weight=1)
            self.cards[k] = card

        lower = ctk.CTkFrame(self.body, fg_color="transparent")
        lower.pack(fill="both", expand=True, pady=(6, 0))
        lower.grid_columnconfigure(0, weight=3)
        lower.grid_columnconfigure(1, weight=1)
        lower.grid_rowconfigure(1, weight=1)
        fb = ctk.CTkFrame(lower, fg_color="transparent")
        fb.grid(row=0, column=0, sticky="ew")
        label(fb, "Event history", 13, "bold").pack(side="left")
        self.sev = option(fb, ["All", "Critical", "High", "Medium", "Low", "Info"], width=110,
                          command=lambda _v: self.refresh())
        self.sev.pack(side="left", padx=8)
        self.search = entry(fb, "Search events (IP, user, rule)...", width=260)
        self.search.pack(side="left", padx=4)
        self.search.bind("<KeyRelease>", lambda _e: self.refresh())
        button(fb, "Clear history", self.clear_events, "danger", 110).pack(side="right")
        self.t_ev = DataTable(lower, [("timestamp", "Detected", 130), ("severity", "Severity", 70),
                                      ("rule", "Rule", 180), ("src_ip", "Source IP", 120), ("username", "User", 90),
                                      ("message", "Log line", 480), ("file", "File", 110)], height=12)
        self.t_ev.grid(row=1, column=0, sticky="nsew", pady=(4, 0))
        self.chart = ChartPanel(lower, "Top attacking IPs", figsize=(3.4, 3))
        self.chart.grid(row=1, column=1, sticky="nsew", padx=(6, 0), pady=(4, 0))
        self._chart_tick = 0

    # ----------------------------------------------------------- paths
    def _add(self, path: str):
        if not path:
            return
        if not os.path.exists(path):
            self.error("Add path", f"Path does not exist: {path}")
            return
        self.c.db.add_monitored_log(os.path.abspath(path))
        self._restart_if_running()
        self.refresh()

    def add_file(self):
        self._add(ask_open_file(self, "Select log file", (("Log files", "*.log *.txt"), ("All files", "*.*"))))

    def add_folder(self):
        self._add(ask_directory(self, "Select log folder"))

    def add_system(self):
        if platform.system() == "Windows":
            self.info("System logs", "Export Windows Security events to a text/CSV file (Event Viewer > Save "
                                     "Filtered Log File As > Text) and add that file.")
            return
        added = [p for p in COMMON_LOGS if os.path.exists(p)]
        for p in added:
            self.c.db.add_monitored_log(p)
        self.info("System logs", ("Added:\n" + "\n".join(added) if added else "No common system log files found.") +
                  "\n\nReading /var/log usually requires root or membership of the 'adm' group.")
        self._restart_if_running()
        self.refresh()

    def add_samples(self):
        for f in sorted(Path(SAMPLE_LOGS_DIR).glob("*.log")):
            row_id = self.c.db.add_monitored_log(str(f))
            self.c.db.update_monitored_log(row_id, last_position=0)
        self.toast("Demo logs added - click 'Start Monitoring' to analyse them", "ok")
        self._restart_if_running()
        self.refresh()

    def _selected_paths(self):
        sel = self.t_paths.selected()
        if not sel:
            self.error("Monitored paths", "Select a path first.")
        return sel

    def remove(self):
        for r in self._selected_paths():
            self.c.db.remove_monitored_log(r["id"])
        self._restart_if_running()
        self.refresh()

    def toggle(self):
        for r in self._selected_paths():
            self.c.db.update_monitored_log(r["id"], enabled=0 if r["enabled"] else 1)
        self._restart_if_running()
        self.refresh()

    def reset_pos(self):
        for r in self._selected_paths():
            self.c.db.update_monitored_log(r["id"], last_position=0, last_inode=None)
        self._restart_if_running()
        self.toast("Read position reset - files will be re-analysed from the beginning")
        self.refresh()

    def _restart_if_running(self):
        if self.c.log_monitor.running:
            self.c.log_monitor.stop()
            self.c.log_monitor.start()

    # --------------------------------------------------------- control
    def start(self):
        if not self.c.db.list_monitored_logs(enabled_only=True):
            self.error("Log monitoring", "Add at least one log file or folder first (or click 'Load demo logs').")
            return
        mode = self.c.log_monitor.start()
        self.toast(f"Log monitoring started ({mode})", "ok")
        self.refresh()

    def stop(self):
        self.c.log_monitor.stop()
        self.refresh()

    def analyze_now(self):
        path = ask_open_file(self, "Analyze log file", (("Log files", "*.log *.txt *.csv"), ("All files", "*.*")))
        if not path:
            return
        self.status.set(f"Analyzing {os.path.basename(path)} ...", COLORS["accent"])

        def done(res):
            by = ", ".join(f"{k}: {v}" for k, v in res["by_severity"].items()) or "nothing suspicious"
            self.info("Log analysis", f"{os.path.basename(path)}\n\n{res['findings']} event(s) detected\n{by}")
            self.refresh()

        self.c.run_task(self.c.log_monitor.analyze_file_once, path, on_done=done,
                        on_error=lambda e: self.error("Log analysis failed", e))

    def clear_events(self):
        if messagebox.askyesno("Clear", "Delete all stored log events?", parent=self):
            self.c.db.clear_table("log_events")
            self.refresh()

    # --------------------------------------------------------- refresh
    def refresh(self):
        lm = self.c.log_monitor
        if lm.running:
            self.status.set(f"Monitoring ({lm.mode}) - {lm.lines_processed} lines processed", "#22c55e")
            self.btn_start.configure(state="disabled")
            self.btn_stop.configure(state="normal")
        else:
            self.status.set("Stopped", "#64748b")
            self.btn_start.configure(state="normal")
            self.btn_stop.configure(state="disabled")
        rows = []
        for r in self.c.db.list_monitored_logs():
            err = lm.errors.get(r["path"], "")
            rows.append({**r, "enabled_s": "yes" if r["enabled"] else "no",
                         "error": err or ("watching" if lm.running and r["enabled"] else "idle")})
        self.t_paths.set_rows(rows)
        db = self.c.db
        evs = db.list_log_events(limit=1500, severity=self.sev.get(), search=self.search.get().strip())
        for e in evs:
            e["file"] = os.path.basename(e.get("file_path") or "")
        self.t_ev.set_rows(evs)
        self.cards["total"].set(db.scalar("SELECT COUNT(*) FROM log_events"))
        self.cards["failed"].set(db.scalar("SELECT COUNT(*) FROM log_events WHERE rule LIKE '%Fail%' OR rule LIKE "
                                           "'%Invalid User%' OR rule LIKE '%Authentication Failure%'"))
        self.cards["bf"].set(db.scalar("SELECT COUNT(*) FROM log_events WHERE rule = 'Brute Force Attack'"))
        self.cards["web"].set(db.scalar("SELECT COUNT(*) FROM log_events WHERE rule LIKE '%Attempt' OR rule LIKE "
                                        "'Web %' OR rule = 'Security Scanner Detected'"))
        if self._chart_tick % 3 == 0:
            top = db.query("SELECT src_ip, COUNT(*) c FROM log_events WHERE IFNULL(src_ip,'') != '' GROUP BY src_ip "
                           "ORDER BY c DESC LIMIT 8")
            self.chart.bar({r["src_ip"]: r["c"] for r in top}, ["#ef4444"], horizontal=True)
        self._chart_tick += 1
