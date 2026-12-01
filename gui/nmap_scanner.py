"""Nmap Scanner page."""
from __future__ import annotations

import json

from core.config import SEVERITY_RANK
from core.tool_manager import ToolNotAvailable, is_admin
from core.validators import ValidationError, validate_ports, validate_scan_target
from gui.common import (COLORS, ChartPanel, Console, DataTable, PageBase, StatusDot, button, checkbox,
                        confirm_authorization, entry, label, option, tabview)
from gui.compat import ctk
from integrations.nmap_integration import PROFILES, TIMINGS, classify_port


class NmapPage(PageBase):
    title = "Nmap Network Scanner"
    subtitle = "Host discovery, port, service & OS detection"

    def build(self):
        self.running = False
        top = ctk.CTkFrame(self.body, fg_color=COLORS["panel"], corner_radius=10)
        top.pack(fill="x", pady=(0, 6))
        r1 = ctk.CTkFrame(top, fg_color="transparent")
        r1.pack(fill="x", padx=10, pady=(10, 4))
        label(r1, "Target", 12, "bold").pack(side="left", padx=(2, 4))
        self.target = entry(r1, "IP / CIDR / range / hostname  e.g. 192.168.56.0/24", width=320)
        self.target.pack(side="left", padx=4)
        label(r1, "Profile", 12, "bold").pack(side="left", padx=(12, 4))
        self.profile = option(r1, list(PROFILES), width=240, command=self._profile_changed)
        self.profile.set("Service & Version Detection")
        self.profile.pack(side="left", padx=4)
        label(r1, "Ports", 12, "bold").pack(side="left", padx=(12, 4))
        self.ports = entry(r1, "e.g. 22,80,443 or 1-1024", width=160)
        self.ports.pack(side="left", padx=4)
        r2 = ctk.CTkFrame(top, fg_color="transparent")
        r2.pack(fill="x", padx=10, pady=(4, 10))
        label(r2, "Timing", 12, "bold").pack(side="left", padx=(2, 4))
        self.timing = option(r2, TIMINGS, width=130)
        self.timing.set("T3 (normal)")
        self.timing.pack(side="left", padx=4)
        self.skip_ping = checkbox(r2, "Skip host discovery (-Pn)")
        self.skip_ping.pack(side="left", padx=10)
        self.scripts = checkbox(r2, "Default NSE scripts (-sC)")
        self.scripts.pack(side="left", padx=10)
        self.btn_scan = button(r2, "▶ Start Scan", self.start, "success", 120)
        self.btn_scan.pack(side="left", padx=(16, 4))
        self.btn_cancel = button(r2, "■ Cancel", self.cancel, "danger", 90, state="disabled")
        self.btn_cancel.pack(side="left", padx=4)
        self.progress = ctk.CTkProgressBar(r2, mode="indeterminate", width=140, progress_color=COLORS["accent"])
        self.progress.pack(side="left", padx=10)
        self.progress.set(0)
        self.status = StatusDot(r2, "Idle", "#64748b")
        self.status.pack(side="left", padx=6)
        priv = "root/Administrator: SYN, OS & UDP scans available" if is_admin() else \
            "Not root: TCP connect scans only (OS/UDP fall back automatically)"
        self.tool_lbl = label(self.body, priv, 11, color=COLORS["muted"], anchor="w")
        self.tool_lbl.pack(fill="x")

        tabs = tabview(self.body)
        tabs.pack(fill="both", expand=True, pady=(4, 0))
        self.tabs = tabs
        t_res, t_hosts, t_chart, t_out, t_hist = (tabs.add("Results"), tabs.add("Hosts"), tabs.add("Visualization"),
                                                  tabs.add("Console Output"), tabs.add("Scan History"))
        sb = ctk.CTkFrame(t_res, fg_color="transparent")
        sb.pack(fill="x")
        self.search = entry(sb, "Search results...", width=260)
        self.search.pack(side="left", pady=4)
        self.search.bind("<KeyRelease>", lambda _e: self.t_res.set_filter(self.search.get()))
        self.only_open = checkbox(sb, "Open ports only", True, command=self._render_last)
        self.only_open.pack(side="left", padx=10)
        self.summary_lbl = label(sb, "", 12, "bold", COLORS["accent"])
        self.summary_lbl.pack(side="left", padx=10)
        self.t_res = DataTable(t_res, [("host", "Host", 130), ("hostname", "Hostname", 160), ("port", "Port", 60),
                                       ("protocol", "Proto", 55), ("state", "State", 70), ("service", "Service", 110),
                                       ("version", "Product / Version", 260), ("severity", "Risk", 70),
                                       ("why", "Assessment", 280)], height=14)
        self.t_res.pack(fill="both", expand=True)
        self.t_hosts = DataTable(t_hosts, [("address", "Address", 130), ("state", "State", 60),
                                           ("hostnames", "Hostnames", 200), ("mac", "MAC", 140),
                                           ("vendor", "Vendor", 150), ("open", "Open ports", 80),
                                           ("os", "OS guess", 320)], height=14, severity_key=None)
        self.t_hosts.pack(fill="both", expand=True)
        self.chart_ports = ChartPanel(t_chart, "Open ports per host", figsize=(6, 3))
        self.chart_ports.pack(side="left", fill="both", expand=True, padx=4, pady=4)
        self.chart_svc = ChartPanel(t_chart, "Services discovered", figsize=(5, 3))
        self.chart_svc.pack(side="left", fill="both", expand=True, padx=4, pady=4)
        self.console = Console(t_out, height=400)
        self.console.pack(fill="both", expand=True)
        hb = ctk.CTkFrame(t_hist, fg_color="transparent")
        hb.pack(fill="x")
        button(hb, "↻ Refresh", self.refresh, "secondary", 100).pack(side="left", pady=4)
        button(hb, "Load selected", self.load_selected, "primary", 120).pack(side="left", padx=6)
        button(hb, "Delete selected", self.delete_selected, "danger", 120).pack(side="left")
        self.t_hist = DataTable(t_hist, [("id", "ID", 50), ("started_at", "Started", 140), ("target", "Target", 170),
                                         ("scan_type", "Profile", 200), ("status", "Status", 90),
                                         ("summary", "Summary", 380)], height=14, severity_key=None,
                                status_key="status", on_double=lambda r: self.load_scan(r["id"]))
        self.t_hist.pack(fill="both", expand=True)
        self._last_hosts: list = []
        self._profile_changed(self.profile.get())

    def _profile_changed(self, value):
        spec = PROFILES.get(value, {})
        try:
            self.ports.configure(state="normal" if spec.get("ports") else "disabled")
        except Exception:  # noqa: BLE001
            pass

    def refresh(self):
        self.t_hist.set_rows(self.c.db.list_scans(tools=["nmap"]))
        info = self.c.tools.status().get("nmap")
        if info is not None and not info.available:
            self.tool_lbl.configure(text="⚠ Nmap not found. " + self.c.tools.install_hint("nmap").replace("\n", "  "),
                                    text_color="#facc15")
        elif info is not None:
            self.tool_lbl.configure(text=f"Nmap {info.version} at {info.path}.  " +
                                    ("Running as root/Administrator." if is_admin()
                                     else "Not root: TCP connect scans; OS/UDP profiles fall back automatically."),
                                    text_color=COLORS["muted"])

    # ------------------------------------------------------------ scan
    def start(self):
        if self.running:
            return
        if not self.c.tools.is_available("nmap"):
            self.error("Nmap not installed", self.c.tools.install_hint("nmap"))
            return
        try:
            target = validate_scan_target(self.target.get())
            ports = validate_ports(self.ports.get()) if PROFILES[self.profile.get()]["ports"] else ""
        except ValidationError as exc:
            self.error("Invalid input", exc)
            return
        if not confirm_authorization(self, self.c, target, "Nmap"):
            return
        self.running = True
        self.btn_scan.configure(state="disabled")
        self.btn_cancel.configure(state="normal")
        self.progress.start()
        self.status.set(f"Scanning {target} ...", COLORS["accent"])
        self.console.clear()
        self.tabs.set("Console Output")
        self.t_res.clear()
        self.c.run_task(self.c.scans.run_nmap, target, self.profile.get(), ports, self.timing.get(),
                        bool(self.skip_ping.get()), bool(self.scripts.get()), self.console.write,
                        on_done=self._done, on_error=self._failed)

    def cancel(self):
        self.c.scans.nmap.cancel()
        self.status.set("Cancelling ...", "#facc15")

    def _finish_ui(self):
        self.running = False
        self.btn_scan.configure(state="normal")
        self.btn_cancel.configure(state="disabled")
        self.progress.stop()
        self.progress.set(0)

    def _done(self, res: dict):
        self._finish_ui()
        color = "#22c55e" if res["status"] == "Completed" else "#facc15"
        self.status.set(f"{res['status']}: {res['summary']}", color)
        self.toast(f"Nmap scan {res['status'].lower()}: {res['summary']}", "ok")
        self.show_hosts(res["hosts"])
        if res["hosts"]:
            self.tabs.set("Results")
        self.refresh()

    def _failed(self, exc: Exception):
        self._finish_ui()
        self.status.set("Error", "#ef4444")
        self.console.write(f"[!] {exc}")
        if isinstance(exc, (ToolNotAvailable, ValidationError)):
            self.error("Nmap", exc)
        else:
            self.error("Nmap scan failed", exc)
        self.refresh()

    # --------------------------------------------------------- results
    def _render_last(self):
        self.show_hosts(self._last_hosts)

    def show_hosts(self, hosts: list[dict]):
        self._last_hosts = hosts
        rows, hrows = [], []
        per_host, services = {}, {}
        only_open = bool(self.only_open.get())
        for h in hosts:
            open_n = 0
            for p in h["ports"]:
                if p["state"] == "open":
                    open_n += 1
                    services[p["service"] or "unknown"] = services.get(p["service"] or "unknown", 0) + 1
                if only_open and p["state"] != "open":
                    continue
                sev, why = classify_port(p) if p["state"] == "open" else ("Info", p["reason"])
                rows.append({"host": h["address"], "hostname": ", ".join(h["hostnames"]), "port": p["port"],
                             "protocol": p["protocol"], "state": p["state"], "service": p["service"],
                             "version": " ".join(x for x in (p["product"], p["version"]) if x),
                             "severity": sev, "why": why})
            per_host[h["address"]] = open_n
            hrows.append({"address": h["address"], "state": h["state"], "hostnames": ", ".join(h["hostnames"]),
                          "mac": h["mac"], "vendor": h["vendor"], "open": open_n,
                          "os": "; ".join(f"{o['name']} ({o['accuracy']}%)" for o in h["os"]) or "-"})
        rows.sort(key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), r["host"], r["port"]))
        self.t_res.set_rows(rows, keep_selection=False)
        self.t_hosts.set_rows(hrows, keep_selection=False)
        up = sum(1 for h in hosts if h["state"] == "up")
        self.summary_lbl.configure(text=f"{up} host(s) up  |  {sum(per_host.values())} open port(s)")
        top = dict(sorted(per_host.items(), key=lambda kv: -kv[1])[:12])
        self.chart_ports.bar(top, horizontal=True)
        self.chart_svc.donut(dict(sorted(services.items(), key=lambda kv: -kv[1])[:8]))

    def load_scan(self, scan_id: int):
        scan = self.c.db.get_scan(scan_id)
        if not scan:
            return
        try:
            data = json.loads(scan["result_json"] or "{}")
        except json.JSONDecodeError:
            data = {}
        self.show_hosts(data.get("hosts", []))
        self.console.set_text(scan.get("raw_output") or "")
        self.status.set(f"Loaded scan #{scan_id}: {scan['summary']}", COLORS["accent"])
        self.tabs.set("Results")

    def load_selected(self):
        sel = self.t_hist.selected()
        if sel:
            self.load_scan(sel[0]["id"])

    def delete_selected(self):
        from tkinter import messagebox
        sel = self.t_hist.selected()
        if sel and messagebox.askyesno("Delete", f"Delete {len(sel)} scan(s) and their findings?", parent=self):
            for r in sel:
                self.c.db.delete_scan(r["id"])
            self.refresh()
