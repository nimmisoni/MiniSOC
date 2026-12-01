"""Wireshark / TShark Analyzer page."""
from __future__ import annotations

import json
import shutil
import threading
import time
from pathlib import Path

from core.config import CAPTURES_DIR, SAMPLE_PCAP_PATH
from core.traffic_analyzer import TrafficAnalyzer
from core.validators import ValidationError, validate_bpf, validate_positive_int
from gui.common import (COLORS, ChartPanel, DataTable, PageBase, StatusDot, TextView, ask_open_file, ask_save_file,
                        button, entry, fmt_bytes, label, open_path, option, tabview)
from gui.compat import ctk


class WiresharkPage(PageBase):
    title = "Wireshark / TShark Analyzer"
    subtitle = "Live capture to PCAP and offline packet analysis"
    refresh_ms = 700

    def build(self):
        self.capturing = False
        self._buffer: list[dict] = []
        self._buf_lock = threading.Lock()
        self._packets: list[dict] = []
        self.current_file = ""
        self.capture_id = None
        self.analyzer: TrafficAnalyzer | None = None

        top = ctk.CTkFrame(self.body, fg_color=COLORS["panel"], corner_radius=10)
        top.pack(fill="x", pady=(0, 6))
        r1 = ctk.CTkFrame(top, fg_color="transparent")
        r1.pack(fill="x", padx=10, pady=(10, 4))
        label(r1, "Interface", 12, "bold").pack(side="left", padx=(2, 4))
        self.iface = option(r1, ["(click Reload)"], width=230)
        self.iface.pack(side="left", padx=4)
        button(r1, "↻ Reload", self.load_interfaces, "secondary", 90).pack(side="left", padx=4)
        label(r1, "Capture filter (BPF)", 12, "bold").pack(side="left", padx=(12, 4))
        self.cfilter = entry(r1, "e.g. port 80 or icmp", width=190)
        self.cfilter.pack(side="left", padx=4)
        label(r1, "Duration (s, 0=manual)", 12, "bold").pack(side="left", padx=(12, 4))
        self.duration = entry(r1, "0", width=60)
        self.duration.insert(0, "60")
        self.duration.pack(side="left", padx=4)
        label(r1, "Max packets", 12, "bold").pack(side="left", padx=(12, 4))
        self.maxpk = entry(r1, "0", width=70)
        self.maxpk.insert(0, "5000")
        self.maxpk.pack(side="left", padx=4)
        r2 = ctk.CTkFrame(top, fg_color="transparent")
        r2.pack(fill="x", padx=10, pady=(4, 10))
        self.btn_start = button(r2, "● Start Capture", self.start_capture, "success", 130)
        self.btn_start.pack(side="left", padx=(2, 4))
        self.btn_stop = button(r2, "■ Stop", self.stop_capture, "danger", 80, state="disabled")
        self.btn_stop.pack(side="left", padx=4)
        button(r2, "\u25b8 Open PCAP", self.open_pcap, "primary", 120).pack(side="left", padx=(16, 4))
        button(r2, "Load demo PCAP", lambda: self.analyze_file(str(SAMPLE_PCAP_PATH)), "secondary", 130).pack(
            side="left", padx=4)
        button(r2, "Save PCAP as...", self.save_as, "secondary", 120).pack(side="left", padx=4)
        label(r2, "Display filter", 12, "bold").pack(side="left", padx=(16, 4))
        self.dfilter = entry(r2, "tshark -Y filter, e.g. dns or tcp.port==80", width=230)
        self.dfilter.pack(side="left", padx=4)
        button(r2, "Apply", self.reanalyze, "secondary", 70).pack(side="left", padx=4)
        self.status = StatusDot(r2, "Idle", "#64748b")
        self.status.pack(side="left", padx=10)
        self.tool_lbl = label(self.body, "", 11, color=COLORS["muted"], anchor="w")
        self.tool_lbl.pack(fill="x")

        tabs = tabview(self.body)
        tabs.pack(fill="both", expand=True, pady=(4, 0))
        self.tabs = tabs
        t_pk, t_stats, t_det, t_hist = (tabs.add("Packets"), tabs.add("Statistics"), tabs.add("Suspicious Patterns"),
                                        tabs.add("Capture History"))
        pane = ctk.CTkFrame(t_pk, fg_color="transparent")
        pane.pack(fill="both", expand=True)
        sb = ctk.CTkFrame(pane, fg_color="transparent")
        sb.pack(fill="x")
        self.search = entry(sb, "Quick search packets...", width=260)
        self.search.pack(side="left", pady=4)
        self.search.bind("<KeyRelease>", lambda _e: self.t_pk.set_filter(self.search.get()))
        self.proto_filter = option(sb, ["All protocols", "TCP", "UDP", "DNS", "HTTP", "TLS", "ICMP", "ARP"],
                                   width=140, command=lambda _v: self._render_packets())
        self.proto_filter.pack(side="left", padx=8)
        self.count_lbl = label(sb, "", 11, color=COLORS["muted"])
        self.count_lbl.pack(side="left", padx=8)
        self.t_pk = DataTable(pane, [("no", "No.", 55), ("time", "Time", 75), ("src", "Source", 150),
                                     ("dst", "Destination", 150), ("proto_disp", "Protocol", 75),
                                     ("length", "Length", 60), ("info", "Info", 460)], height=12, severity_key=None,
                              on_select=self._show_packet, selectmode="browse")
        self.t_pk.pack(fill="both", expand=True)
        self.detail = TextView(pane, height=120, mono_font=True)
        self.detail.pack(fill="x", pady=(4, 0))

        charts = ctk.CTkFrame(t_stats, fg_color="transparent")
        charts.pack(fill="both", expand=True)
        self.chart_proto = ChartPanel(charts, "Protocol hierarchy", figsize=(4.5, 3))
        self.chart_proto.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        self.chart_talk = ChartPanel(charts, "Top talkers (packets)", figsize=(4.5, 3))
        self.chart_talk.grid(row=0, column=1, sticky="nsew", padx=4, pady=4)
        charts.grid_columnconfigure((0, 1), weight=1)
        charts.grid_rowconfigure(0, weight=1)
        charts.grid_rowconfigure(1, weight=1)
        self.t_conv = DataTable(charts, [("pair", "Conversation", 300), ("count", "Packets", 80)], height=6,
                                severity_key=None)
        self.t_conv.grid(row=1, column=0, sticky="nsew", padx=4, pady=4)
        self.t_ports = DataTable(charts, [("item", "Top destination port / DNS query", 300), ("count", "Count", 80)],
                                 height=6, severity_key=None)
        self.t_ports.grid(row=1, column=1, sticky="nsew", padx=4, pady=4)

        self.t_det = DataTable(t_det, [("time", "Time", 75), ("severity", "Severity", 75), ("rule", "Pattern", 160),
                                       ("src", "Source", 140), ("dst", "Destination", 160),
                                       ("description", "Description", 520)], height=14)
        self.t_det.pack(fill="both", expand=True)
        hb = ctk.CTkFrame(t_hist, fg_color="transparent")
        hb.pack(fill="x")
        button(hb, "↻ Refresh", self.refresh_history, "secondary", 100).pack(side="left", pady=4)
        button(hb, "Analyze selected", self._analyze_hist, "primary", 140).pack(side="left", padx=6)
        button(hb, "Open captures folder", lambda: open_path(str(CAPTURES_DIR)), "secondary", 170).pack(side="left")
        self.t_hist = DataTable(t_hist, [("id", "ID", 45), ("started_at", "Started", 140), ("ended_at", "Ended", 140),
                                         ("interface", "Interface", 100), ("packet_count", "Packets", 70),
                                         ("status", "Status", 90), ("file_path", "File", 420)], height=14,
                                severity_key=None, status_key="status",
                                on_double=lambda r: self.analyze_file(r["file_path"]))
        self.t_hist.pack(fill="both", expand=True)

    def on_show(self):
        super().on_show()
        if not getattr(self, "_ifaces_loaded", False):
            self._ifaces_loaded = True
            self.load_interfaces()
        self.refresh_history()

    # ------------------------------------------------------- interfaces
    def _tool_status(self) -> bool:
        info = self.c.tools.status().get("tshark") or self.c.tools.info("tshark")
        if not info.available:
            self.tool_lbl.configure(text="⚠ TShark not installed - live capture disabled; PCAP files are analysed "
                                         "with Scapy / built-in parser.   " +
                                         self.c.tools.install_hint("tshark").split("\n")[2].strip(),
                                    text_color="#facc15")
            self.btn_start.configure(state="disabled")
            return False
        self.tool_lbl.configure(text=f"TShark {info.version} at {info.path}", text_color=COLORS["muted"])
        if not self.capturing:
            self.btn_start.configure(state="normal")
        return True

    def load_interfaces(self):
        if not self._tool_status():
            return

        def work():
            return self.c.tshark.list_interfaces()

        def done(ifaces):
            if not ifaces:
                self.iface.configure(values=["(no interfaces - check permissions)"])
                self.iface.set("(no interfaces - check permissions)")
                return
            self._iface_map = {label_: name for name, label_ in ifaces}
            labels = list(self._iface_map)
            self.iface.configure(values=labels)
            self.iface.set(labels[0])

        self.c.run_task(work, on_done=done, on_error=lambda e: self.error("TShark interfaces", e))

    # ---------------------------------------------------------- capture
    def start_capture(self):
        if self.capturing or not self._tool_status():
            return
        imap = getattr(self, "_iface_map", {})
        iface = imap.get(self.iface.get())
        if not iface:
            self.error("Interface", "Select a capture interface first (click Reload).")
            return
        try:
            bpf = validate_bpf(self.cfilter.get())
            duration = validate_positive_int(self.duration.get() or "0", "Duration", 0,
                                             self.c.db.get_int_setting("tshark_max_duration", 3600))
            maxpk = validate_positive_int(self.maxpk.get() or "0", "Max packets", 0, 10_000_000)
        except ValidationError as exc:
            self.error("Invalid input", exc)
            return
        CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
        fname = CAPTURES_DIR / f"capture_{time.strftime('%Y%m%d_%H%M%S')}_{iface.replace('/', '_')[:20]}.pcap"
        self.current_file = str(fname)
        self.capture_id = self.c.db.add_capture(iface, bpf, str(fname), self.c.user_id)
        db = self.c.db
        thresholds = {k: db.get_setting(k) for k in ("portscan_threshold", "portscan_window_seconds",
                                                    "synflood_threshold", "icmpflood_threshold",
                                                    "dns_query_length_threshold", "exfil_bytes_threshold")}
        self.analyzer = TrafficAnalyzer(thresholds, self.c.watchlist())
        self._packets = []
        self.t_pk.clear()
        self.t_det.clear()
        self.capturing = True
        self.btn_start.configure(state="disabled")
        self.btn_stop.configure(state="normal")
        self.status.set(f"Capturing on {iface} ...", "#22c55e")
        self.tabs.set("Packets")
        self._stderr: list[str] = []

        def on_packet(p):
            with self._buf_lock:
                self._buffer.append(p)

        self.c.run_task(self.c.tshark.capture, iface, str(fname), bpf, duration, maxpk, on_packet,
                        self._stderr.append, self.c.db.get_int_setting("tshark_max_duration", 3600),
                        on_done=self._capture_done, on_error=self._capture_failed)

    def stop_capture(self):
        self.c.tshark.stop()
        self.status.set("Stopping capture ...", "#facc15")

    def _capture_done(self, res):
        self.capturing = False
        self.btn_stop.configure(state="disabled")
        self._tool_status()
        self.refresh()  # flush buffer
        n = len(self._packets)
        ok = Path(self.current_file).exists()
        err = "\n".join(x for x in self._stderr if "Capturing on" not in x and not x.strip().isdigit())
        status = "Completed" if ok else "Error"
        summary = self.analyzer.summary() if self.analyzer else {}
        self.c.db.update_capture(self.capture_id, ended_at=time.strftime("%Y-%m-%d %H:%M:%S"), packet_count=n,
                                 status=status, summary_json=json.dumps(summary, default=str))
        if ok:
            self.status.set(f"Capture saved: {Path(self.current_file).name} ({n} packets)", "#22c55e")
            self.toast(f"Capture saved to {self.current_file}", "ok")
            self._update_stats()
        else:
            self.status.set("Capture failed", "#ef4444")
            self.error("Capture failed", (err or res.stderr or "No output file was created.")[:1500] +
                       "\n\nOn Linux add your user to the 'wireshark' group or run as root.")
        self.refresh_history()

    def _capture_failed(self, exc):
        self.capturing = False
        self.btn_stop.configure(state="disabled")
        self._tool_status()
        self.status.set("Error", "#ef4444")
        if self.capture_id:
            self.c.db.update_capture(self.capture_id, status="Error", ended_at=time.strftime("%Y-%m-%d %H:%M:%S"))
        self.error("Capture failed", exc)

    def refresh(self):
        with self._buf_lock:
            batch, self._buffer = self._buffer, []
        if not batch:
            return
        dets = []
        for p in batch:
            p["proto_disp"] = (p.get("app") or p.get("proto") or "").upper()
            if self.analyzer:
                dets.extend(self.analyzer.process(p))
        self._packets.extend(batch)
        self.t_pk.append_rows(batch[-500:], max_rows=3000)
        self.count_lbl.configure(text=f"{len(self._packets)} packets captured")
        self._raise(dets, "TShark capture")
        if len(self._packets) % 200 < len(batch):
            self._update_stats()

    def _raise(self, dets, source):
        rows = []
        for d in dets:
            rows.append(d.as_dict())
            self.c.db.add_network_event("detection", "", d.src, None, d.dst.split(",")[0], None, None, d.severity,
                                        f"{d.rule}: {d.description}", "tshark")
            self.c.alerts.raise_alert(d.severity, d.rule, d.description, f"Wireshark Analyzer ({source})",
                                      src_ip=d.src, dst_ip=d.dst.split(",")[0])
        if rows:
            self.t_det.set_rows(rows + self.t_det.rows())

    # --------------------------------------------------------- offline
    def open_pcap(self):
        path = ask_open_file(self, "Open capture file", (("Capture files", "*.pcap *.pcapng *.cap"),
                                                         ("All files", "*.*")))
        if path:
            self.analyze_file(path)

    def reanalyze(self):
        if self.current_file and not self.capturing:
            self.analyze_file(self.current_file)

    def _analyze_hist(self):
        sel = self.t_hist.selected()
        if sel:
            self.analyze_file(sel[0]["file_path"])

    def analyze_file(self, path: str):
        if self.capturing:
            self.error("Busy", "Stop the running capture first.")
            return
        if not path or not Path(path).is_file():
            self.error("Open PCAP", f"File not found:\n{path}")
            return
        dfilter = self.dfilter.get().strip()
        if dfilter and any(ch in dfilter for ch in (";", "`", "$", "\n")):
            self.error("Display filter", "Display filter contains forbidden characters.")
            return
        self.current_file = path
        self.status.set(f"Analyzing {Path(path).name} ...", COLORS["accent"])
        db = self.c.db

        def work():
            pkts, engine = self.c.tshark.read_pcap(path, dfilter if self.c.tshark.available else "")
            thresholds = {k: db.get_setting(k) for k in ("portscan_threshold", "portscan_window_seconds",
                                                        "synflood_threshold", "icmpflood_threshold",
                                                        "dns_query_length_threshold", "exfil_bytes_threshold")}
            an = TrafficAnalyzer(thresholds, self.c.watchlist())
            summary, dets = an.analyze_packets(pkts)
            return pkts, engine, an, dets

        def done(result):
            pkts, engine, an, dets = result
            for p in pkts:
                p["proto_disp"] = (p.get("app") or p.get("proto") or "").upper()
            self._packets = pkts
            self.analyzer = an
            self._render_packets()
            self.t_det.clear()
            self._raise(dets, Path(path).name)
            self._update_stats()
            note = " (display filter needs TShark)" if dfilter and engine != "TShark" else ""
            self.status.set(f"{len(pkts)} packets analysed with {engine}, {len(dets)} suspicious pattern(s){note}",
                            "#22c55e" if not dets else "#f97316")
            if dets:
                self.toast(f"{len(dets)} suspicious traffic pattern(s) found in {Path(path).name}", "warn")

        self.c.run_task(work, on_done=done, on_error=lambda e: (self.status.set("Error", "#ef4444"),
                                                                self.error("PCAP analysis failed", e)))

    def _render_packets(self):
        pf = self.proto_filter.get()
        rows = self._packets if pf == "All protocols" else [
            p for p in self._packets if pf in (p.get("proto_disp"), (p.get("proto") or "").upper())]
        self.t_pk.set_rows(rows[:20000], keep_selection=False)
        extra = f" (showing first 20000)" if len(rows) > 20000 else ""
        self.count_lbl.configure(text=f"{len(rows)} of {len(self._packets)} packets{extra}")

    def _update_stats(self):
        if not self.analyzer:
            return
        s = self.analyzer.summary()
        self.chart_proto.donut(dict(list(s["protocols"].items())[:8]))
        self.chart_talk.bar(dict(s["top_talkers"][:8]), horizontal=True)
        self.t_conv.set_rows([{"pair": a, "count": b} for a, b in s["top_conversations"]])
        self.t_ports.set_rows([{"item": f"port {a}", "count": b} for a, b in s["top_dst_ports"]] +
                              [{"item": f"DNS {a}", "count": b} for a, b in s["top_dns_queries"]])
        self.count_lbl.configure(text=f"{s['packets']} packets, {fmt_bytes(s['bytes'])}")

    def _show_packet(self, sel):
        if not sel:
            return
        p = sel[0]
        lines = [f"Frame {p.get('no')}  time {p.get('time')}  length {p.get('length')} bytes",
                 f"Source      : {p.get('src')}  port {p.get('sport') or '-'}",
                 f"Destination : {p.get('dst')}  port {p.get('dport') or '-'}",
                 f"Transport   : {p.get('proto')}   Application: {p.get('app') or '-'}",
                 f"Protocols   : {p.get('protocols', '-')}", f"Info        : {p.get('info')}"]
        if p.get("tcp_flags") is not None:
            from integrations.pcap_parser import tcp_flag_str
            lines.append(f"TCP flags   : {tcp_flag_str(p['tcp_flags'])} (0x{p['tcp_flags']:03x})")
        if p.get("dns_query"):
            lines.append(f"DNS query   : {p['dns_query']}")
        if p.get("http"):
            lines.append("HTTP        :\n" + p["http"][:800])
        if p.get("arp_mac"):
            lines.append(f"ARP         : {p['arp_ip']} is-at {p['arp_mac']}")
        self.detail.set_text("\n".join(lines))

    def save_as(self):
        if not self.current_file or not Path(self.current_file).is_file():
            self.error("Save PCAP", "No capture file loaded.")
            return
        dest = ask_save_file(self, "Save capture as", ".pcap", (("PCAP", "*.pcap"),),
                             Path(self.current_file).name)
        if dest:
            shutil.copy2(self.current_file, dest)
            self.toast(f"Saved {dest}", "ok")

    def refresh_history(self):
        self.t_hist.set_rows(self.c.db.list_captures())
