"""Network Monitoring page (Scapy live sniffing / psutil fallback)."""
from __future__ import annotations

from core.validators import ValidationError, validate_bpf
from gui.common import (COLORS, DataTable, PageBase, StatCard, StatusDot, button, entry, fmt_bytes, label, option,
                        tabview)
from gui.compat import ctk
from integrations.network_capture import HAVE_SCAPY, NetworkMonitor, active_connections, list_interfaces


class NetworkMonitorPage(PageBase):
    title = "Network Monitoring"
    subtitle = "Live packets, connections and traffic anomaly detection"
    refresh_ms = 1000

    def build(self):
        self._seq = 0
        self._tick_n = 0
        ctrl = ctk.CTkFrame(self.body, fg_color=COLORS["panel"], corner_radius=10)
        ctrl.pack(fill="x", pady=(0, 6))
        label(ctrl, "Interface", 12, "bold").pack(side="left", padx=(12, 4), pady=10)
        ifaces = ["All interfaces"] + [i["name"] for i in list_interfaces()]
        self.iface = option(ctrl, ifaces, width=170)
        default = self.c.db.get_setting("default_interface", "")
        self.iface.set(default if default in ifaces else ifaces[0])
        self.iface.pack(side="left", padx=4)
        label(ctrl, "BPF filter", 12, "bold").pack(side="left", padx=(12, 4))
        self.bpf = entry(ctrl, "e.g. tcp or udp port 53", width=200)
        self.bpf.pack(side="left", padx=4)
        label(ctrl, "Engine", 12, "bold").pack(side="left", padx=(12, 4))
        ok, why = NetworkMonitor.can_sniff()
        self.engine = option(ctrl, ["Scapy (packet capture)", "psutil (connections)"] if HAVE_SCAPY
                             else ["psutil (connections)"], width=190)
        self.engine.set("Scapy (packet capture)" if ok else "psutil (connections)")
        self.engine.pack(side="left", padx=4)
        self.btn_start = button(ctrl, "▶ Start", self.start, "success", 90)
        self.btn_start.pack(side="left", padx=(12, 4))
        self.btn_stop = button(ctrl, "■ Stop", self.stop, "danger", 90, state="disabled")
        self.btn_stop.pack(side="left", padx=4)
        self.status = StatusDot(ctrl, "Stopped", "#64748b")
        self.status.pack(side="left", padx=12)
        self.engine_note = label(self.body, f"Capture capability: {why}", 11, color=COLORS["muted"], anchor="w")
        self.engine_note.pack(fill="x", pady=(0, 4))

        stats = ctk.CTkFrame(self.body, fg_color="transparent")
        stats.pack(fill="x")
        self.cards = {}
        for i, (k, t, col) in enumerate([("TOTAL", "Packets/Events", COLORS["accent"]), ("bytes", "Traffic", "#22c55e"),
                                         ("pps", "Packets/sec", "#a78bfa"), ("TCP", "TCP", "#3b82f6"),
                                         ("UDP", "UDP", "#f97316"), ("ICMP", "ICMP", "#eab308"),
                                         ("DNS", "DNS", "#ec4899"), ("det", "Detections", "#ef4444")]):
            card = StatCard(stats, t, "0", col)
            card.grid(row=0, column=i, sticky="nsew", padx=3, pady=3)
            stats.grid_columnconfigure(i, weight=1)
            self.cards[k] = card

        tabs = tabview(self.body)
        tabs.pack(fill="both", expand=True, pady=(4, 0))
        t_live = tabs.add("Live Packets")
        t_conn = tabs.add("Active Connections")
        t_det = tabs.add("Detections")
        t_if = tabs.add("Interfaces")

        bar = ctk.CTkFrame(t_live, fg_color="transparent")
        bar.pack(fill="x")
        self.live_search = entry(bar, "Filter displayed packets (IP, protocol, port...)", width=320)
        self.live_search.pack(side="left", pady=4)
        self.live_search.bind("<KeyRelease>", lambda _e: self.t_live.set_filter(self.live_search.get()))
        button(bar, "Clear", lambda: self.t_live.clear(), "secondary", 80).pack(side="left", padx=6)
        self.paused = False
        self.btn_pause = button(bar, "Pause view", self.toggle_pause, "secondary", 100)
        self.btn_pause.pack(side="left")
        self.t_live = DataTable(t_live, [("no", "#", 50), ("time", "Time", 75), ("src", "Source", 150),
                                         ("sport", "S.Port", 60), ("dst", "Destination", 150), ("dport", "D.Port", 60),
                                         ("proto_disp", "Protocol", 75), ("length", "Length", 60),
                                         ("info", "Info", 420)], height=14, severity_key=None)
        self.t_live.pack(fill="both", expand=True)

        bar = ctk.CTkFrame(t_conn, fg_color="transparent")
        bar.pack(fill="x")
        button(bar, "↻ Refresh", self.refresh_connections, "secondary", 100).pack(side="left", pady=4)
        self.only_ext = ctk.CTkCheckBox(bar, text="External only", command=self.refresh_connections)
        self.only_ext.pack(side="left", padx=10)
        self.conn_lbl = label(bar, "", 11, color=COLORS["muted"])
        self.conn_lbl.pack(side="left", padx=10)
        self.t_conn = DataTable(t_conn, [("proto", "Proto", 55), ("local", "Local address", 170),
                                         ("remote", "Remote address", 190), ("status", "State", 100),
                                         ("pid", "PID", 60), ("process", "Process", 140),
                                         ("suspicious", "Suspicious indicators", 330)], height=14, severity_key=None)
        self.t_conn.pack(fill="both", expand=True)

        self.t_det = DataTable(t_det, [("time", "Time", 75), ("severity", "Severity", 75), ("rule", "Rule", 150),
                                       ("src", "Source", 140), ("dst", "Destination", 160),
                                       ("description", "Description", 500)], height=14)
        self.t_det.pack(fill="both", expand=True)

        button(t_if, "↻ Refresh", self.refresh_interfaces, "secondary", 100).pack(anchor="w", pady=4)
        self.t_if = DataTable(t_if, [("name", "Interface", 120), ("up_s", "Status", 60), ("ipv4", "IPv4", 160),
                                     ("ipv6", "IPv6", 220), ("mac", "MAC", 140), ("speed", "Mbps", 60),
                                     ("sent", "Sent", 90), ("recv", "Received", 90)], height=14, severity_key=None)
        self.t_if.pack(fill="both", expand=True)
        self.refresh_interfaces()

    # ------------------------------------------------------------ actions
    def start(self):
        bpf = self.bpf.get().strip()
        try:
            bpf = validate_bpf(bpf)
        except ValidationError as exc:
            self.error("Invalid filter", exc)
            return
        iface = self.iface.get()
        iface = "" if iface == "All interfaces" else iface
        prefer = self.engine.get().startswith("Scapy")
        if prefer:
            ok, why = NetworkMonitor.can_sniff()
            if not ok:
                self.info("Scapy unavailable", f"{why}.\n\nStarting the psutil connection monitor instead.\n"
                                               "Run MiniSOC with sudo (Linux) or as Administrator (Windows) for "
                                               "packet-level capture.")
                prefer = False
        self.t_live.clear()
        self.t_det.clear()
        self._seq = 0
        engine = self.c.network.start(iface, bpf, prefer_scapy=prefer)
        self.status.set(f"Monitoring ({engine})", "#22c55e")
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.toast(f"Network monitoring started using {engine}", "ok")

    def stop(self):
        self.c.network.stop()
        self.status.set("Stopped", "#64748b")
        self.btn_start.configure(state="normal")
        self.btn_stop.configure(state="disabled")
        self.toast("Network monitoring stopped")

    def toggle_pause(self):
        self.paused = not self.paused
        self.btn_pause.configure(text="Resume view" if self.paused else "Pause view")

    # ------------------------------------------------------------ refresh
    def refresh(self):
        mon = self.c.network
        snap = mon.snapshot()
        cnt = snap["counters"]
        self.cards["TOTAL"].set(cnt.get("TOTAL", 0))
        self.cards["bytes"].set(fmt_bytes(snap["bytes"]))
        self.cards["pps"].set(f"{snap['pps']:.1f}")
        tcp = sum(v for k, v in cnt.items() if k in ("TCP", "HTTP", "TLS", "SSH", "FTP", "TELNET", "SMTP", "RDP",
                                                      "SMB"))
        self.cards["TCP"].set(tcp)
        self.cards["UDP"].set(sum(v for k, v in cnt.items() if k in ("UDP", "NTP", "DHCP", "SNMP", "MDNS", "SSDP")))
        self.cards["ICMP"].set(cnt.get("ICMP", 0) + cnt.get("ICMPV6", 0))
        self.cards["DNS"].set(cnt.get("DNS", 0))
        self.cards["det"].set(len(snap["detections"]))
        if snap["running"]:
            self.status.set(f"Monitoring ({snap['engine']}) - {snap['uptime']}s", "#22c55e")
            self.btn_start.configure(state="disabled")
            self.btn_stop.configure(state="normal")
        if snap["error"]:
            self.engine_note.configure(text=snap["error"], text_color="#facc15")
        if not self.paused:
            new = mon.packets_since(self._seq)
            if new:
                self._seq = new[-1]["seq"]
                for p in new:
                    p["proto_disp"] = p.get("app") or p.get("proto")
                self.t_live.append_rows(new[-300:], max_rows=1000)
        dets = snap["detections"]
        if len(dets) != len(self.t_det.rows()):
            self.t_det.set_rows(list(reversed(dets)))
        self._tick_n += 1
        if self._tick_n % 5 == 1:
            self.refresh_connections()

    def refresh_connections(self):
        try:
            rows = active_connections(self.c.watchlist())
        except Exception as exc:  # noqa: BLE001
            self.conn_lbl.configure(text=f"Error: {exc}")
            return
        if self.only_ext.get():
            rows = [r for r in rows if r["external"]]
        for r in rows:
            r["_flag"] = bool(r["suspicious"])
        sus = sum(1 for r in rows if r["suspicious"])
        est = sum(1 for r in rows if r["status"] == "ESTABLISHED")
        self.conn_lbl.configure(text=f"{len(rows)} sockets, {est} established, {sus} suspicious")
        rows.sort(key=lambda r: (not r["suspicious"], r["status"] != "ESTABLISHED"))
        self.t_conn.set_rows(rows)

    def refresh_interfaces(self):
        rows = []
        for i in list_interfaces():
            rows.append({**i, "up_s": "UP" if i["up"] else "DOWN", "sent": fmt_bytes(i["bytes_sent"]),
                         "recv": fmt_bytes(i["bytes_recv"])})
        self.t_if.set_rows(rows)
