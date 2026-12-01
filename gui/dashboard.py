"""SOC Dashboard - KPIs, charts, recent incidents, scans and system resources."""
from __future__ import annotations

from datetime import datetime, timedelta

import psutil

from gui.common import (COLORS, SEVERITY_COLORS, ChartPanel, DataTable, PageBase, StatCard, button, font,
                        fmt_bytes, label, panel)
from gui.compat import ctk


class DashboardPage(PageBase):
    title = "SOC Dashboard"
    subtitle = "Real-time security overview"
    refresh_ms = 5000

    def build(self):
        self._tick_count = 0
        self._last_io = None
        self.refresh_ms = max(2, self.c.db.get_int_setting("dashboard_refresh_seconds", 5)) * 1000
        button(self.header_right, "↻ Refresh", self.refresh, "secondary", 100).pack(side="right")

        # ---- KPI row
        kpi = ctk.CTkFrame(self.body, fg_color="transparent")
        kpi.pack(fill="x")
        self.cards = {}
        specs = [("events", "Security Events", COLORS["accent"]), ("critical", "Critical", SEVERITY_COLORS["Critical"]),
                 ("high", "High", SEVERITY_COLORS["High"]), ("medium", "Medium", SEVERITY_COLORS["Medium"]),
                 ("low", "Low", SEVERITY_COLORS["Low"]), ("incidents", "Open Incidents", "#a78bfa"),
                 ("susp", "Suspicious IPs", "#f472b6"), ("conns", "Active Connections", "#22c55e")]
        for i, (key, title, color) in enumerate(specs):
            card = StatCard(kpi, title, "0", color)
            card.grid(row=0, column=i, sticky="nsew", padx=4, pady=4)
            kpi.grid_columnconfigure(i, weight=1)
            self.cards[key] = card

        # ---- middle row: charts + resources
        mid = ctk.CTkFrame(self.body, fg_color="transparent")
        mid.pack(fill="both", expand=True, pady=(4, 0))
        for i in range(4):
            mid.grid_columnconfigure(i, weight=1, uniform="mid")
        mid.grid_rowconfigure(0, weight=1)
        self.chart_sev = ChartPanel(mid, "Alerts by severity")
        self.chart_sev.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        self.chart_timeline = ChartPanel(mid, "Alerts - last 24 hours")
        self.chart_timeline.grid(row=0, column=1, sticky="nsew", padx=4, pady=4)
        self.chart_proto = ChartPanel(mid, "Network traffic by protocol (24h)")
        self.chart_proto.grid(row=0, column=2, sticky="nsew", padx=4, pady=4)

        res = panel(mid)
        res.grid(row=0, column=3, sticky="nsew", padx=4, pady=4)
        label(res, "System resources", 12, "bold").pack(anchor="w", padx=12, pady=(8, 4))
        self.bars = {}
        for key, name in (("cpu", "CPU"), ("mem", "Memory"), ("disk", "Disk")):
            row = ctk.CTkFrame(res, fg_color="transparent")
            row.pack(fill="x", padx=12, pady=3)
            lbl = label(row, f"{name}: -", 11, color=COLORS["muted"], anchor="w")
            lbl.pack(fill="x")
            bar = ctk.CTkProgressBar(row, height=10, progress_color=COLORS["accent"], fg_color=COLORS["panel2"])
            bar.pack(fill="x", pady=(2, 0))
            bar.set(0)
            self.bars[key] = (lbl, bar)
        label(res, "Network traffic", 12, "bold").pack(anchor="w", padx=12, pady=(10, 2))
        self.net_lbl = label(res, "-", 11, color=COLORS["muted"], anchor="w", justify="left")
        self.net_lbl.pack(fill="x", padx=12)
        label(res, "Vulnerability findings", 12, "bold").pack(anchor="w", padx=12, pady=(10, 2))
        self.vuln_lbl = label(res, "-", 11, color=COLORS["muted"], anchor="w", justify="left")
        self.vuln_lbl.pack(fill="x", padx=12, pady=(0, 8))

        # ---- bottom row: tables
        bottom = ctk.CTkFrame(self.body, fg_color="transparent")
        bottom.pack(fill="both", expand=True, pady=(4, 0))
        for i, w in enumerate((3, 2, 2)):
            bottom.grid_columnconfigure(i, weight=w, uniform="bot")
        bottom.grid_rowconfigure(1, weight=1)
        label(bottom, "Recent alerts", 13, "bold").grid(row=0, column=0, sticky="w", padx=6)
        label(bottom, "Recent incidents", 13, "bold").grid(row=0, column=1, sticky="w", padx=6)
        label(bottom, "Recent scans", 13, "bold").grid(row=0, column=2, sticky="w", padx=6)
        self.t_alerts = DataTable(bottom, [("timestamp", "Time", 130), ("severity", "Severity", 70),
                                           ("category", "Category", 130), ("src_ip", "Source", 110),
                                           ("description", "Description", 300)], height=7,
                                  on_double=lambda _r: self.app.show_page("alerts"))
        self.t_alerts.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self.t_inc = DataTable(bottom, [("id", "ID", 40), ("severity", "Severity", 70), ("status", "Status", 90),
                                        ("title", "Title", 220)], height=7,
                               on_double=lambda _r: self.app.show_page("alerts"))
        self.t_inc.grid(row=1, column=1, sticky="nsew", padx=4, pady=4)
        self.t_scans = DataTable(bottom, [("tool", "Tool", 70), ("target", "Target", 140), ("status", "Status", 80),
                                          ("summary", "Summary", 220)], height=7, severity_key=None,
                                 status_key="status")
        self.t_scans.grid(row=1, column=2, sticky="nsew", padx=4, pady=4)

    def refresh(self):
        db = self.c.db
        s = db.dashboard_stats()
        sev = s["alerts_by_severity"]
        self.cards["events"].set(s["total_events"], f"{s['events_24h']} in last 24h")
        self.cards["critical"].set(sev["Critical"])
        self.cards["high"].set(sev["High"])
        self.cards["medium"].set(sev["Medium"])
        self.cards["low"].set(sev["Low"])
        self.cards["incidents"].set(s["open_incidents"])
        self.cards["susp"].set(len(s["suspicious_ips"]))
        try:
            conns = [c for c in psutil.net_connections(kind="inet") if c.status == "ESTABLISHED"]
            self.cards["conns"].set(len(conns), "established TCP")
        except (psutil.AccessDenied, PermissionError):
            self.cards["conns"].set("n/a", "needs privileges")

        cpu = psutil.cpu_percent(interval=None)
        mem = psutil.virtual_memory()
        try:
            import os
            disk = psutil.disk_usage(os.path.abspath(os.sep))
        except OSError:
            disk = None
        for key, pct, text in (("cpu", cpu, f"CPU: {cpu:.0f}% ({psutil.cpu_count()} cores)"),
                               ("mem", mem.percent, f"Memory: {mem.percent:.0f}% of {fmt_bytes(mem.total)}"),
                               ("disk", disk.percent if disk else 0,
                                f"Disk: {disk.percent:.0f}% of {fmt_bytes(disk.total)}" if disk else "Disk: n/a")):
            lbl, bar = self.bars[key]
            lbl.configure(text=text)
            bar.set(min(1.0, pct / 100))
            bar.configure(progress_color=SEVERITY_COLORS["Critical"] if pct > 90 else
                          SEVERITY_COLORS["Medium"] if pct > 75 else COLORS["accent"])
        io = psutil.net_io_counters()
        rate = ""
        if self._last_io is not None:
            dt = self.refresh_ms / 1000
            rate = (f"\n↑ {fmt_bytes((io.bytes_sent - self._last_io.bytes_sent) / dt)}/s   "
                    f"↓ {fmt_bytes((io.bytes_recv - self._last_io.bytes_recv) / dt)}/s")
        self._last_io = io
        mon = self.c.network.snapshot()
        self.net_lbl.configure(text=f"Sent {fmt_bytes(io.bytes_sent)}  |  Recv {fmt_bytes(io.bytes_recv)}{rate}\n"
                                    f"Monitor: {mon['engine']}  packets: {mon['counters'].get('TOTAL', 0)}")
        f = s["findings_by_severity"]
        self.vuln_lbl.configure(text=f"Critical {f.get('Critical', 0)} | High {f.get('High', 0)} | "
                                     f"Medium {f.get('Medium', 0)}\nLow {f.get('Low', 0)} | Info {f.get('Info', 0)}"
                                     f"   ({s['scans_total']} scans, {s['malicious_iocs']} malicious IOCs)")

        self.t_alerts.set_rows(db.list_alerts(limit=25))
        self.t_inc.set_rows(db.list_incidents(limit=25))
        self.t_scans.set_rows(db.list_scans(limit=25))

        # charts are heavier - refresh every 3rd tick
        if self._tick_count % 3 == 0:
            self.chart_sev.bar({k: sev[k] for k in ("Critical", "High", "Medium", "Low")}, SEVERITY_COLORS)
            tl = {r["hour"]: r["c"] for r in db.alerts_timeline(24)}
            now = datetime.now()
            hours = [(now - timedelta(hours=h)).strftime("%Y-%m-%d %H") for h in range(23, -1, -1)]
            self.chart_timeline.line([h[-2:] + "h" for h in hours], [tl.get(h, 0) for h in hours], "alerts")
            proto = db.query("SELECT protocol, SUM(length) n FROM network_events WHERE event_type='protocol_stats'"
                             " AND timestamp >= ? GROUP BY protocol ORDER BY n DESC LIMIT 7",
                             ((now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S"),))
            data = {r["protocol"]: int(r["n"] or 0) for r in proto}
            live = {k: v for k, v in mon.get("unsaved", {}).items() if k != "TOTAL"}
            for k, v in live.items():
                data[k] = data.get(k, 0) + v
            top = dict(sorted(data.items(), key=lambda kv: -kv[1])[:7])
            self.chart_proto.donut(top)
        self._tick_count += 1

    def on_show(self):
        self._tick_count = 0
        super().on_show()
