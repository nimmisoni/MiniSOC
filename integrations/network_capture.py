"""
Live network monitoring.

Engine 1 (preferred): Scapy packet sniffing - needs root / CAP_NET_RAW
                      (Administrator + Npcap on Windows).
Engine 2 (fallback):  psutil - polls the OS connection table and interface
                      counters. Works without privileges, so the module is
                      always usable for demonstrations.

Both engines feed the same TrafficAnalyzer and raise alerts through the
AlertEngine.
"""
from __future__ import annotations

import socket
import threading
import time
from collections import Counter, deque

import psutil

from core.config import SUSPICIOUS_PORTS
from core.event_manager import MONITOR_STATUS
from core.logger import get_logger
from core.tool_manager import is_admin
from core.traffic_analyzer import TrafficAnalyzer
from core.validators import is_private_ip

log = get_logger("netmon")

try:  # Scapy is optional
    from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Raw, conf, sniff  # type: ignore
    try:
        from scapy.all import IPv6  # type: ignore
    except ImportError:  # pragma: no cover
        IPv6 = None
    conf.verb = 0
    HAVE_SCAPY = True
except Exception:  # noqa: BLE001 - scapy raises various errors without libpcap
    HAVE_SCAPY = False

APP_PORTS = {53: "DNS", 80: "HTTP", 443: "TLS", 22: "SSH", 21: "FTP", 23: "TELNET", 25: "SMTP",
             3389: "RDP", 445: "SMB", 123: "NTP", 67: "DHCP", 68: "DHCP", 8080: "HTTP"}


def scapy_to_dict(p, number: int = 0) -> dict:
    """Convert a Scapy packet into MiniSOC's normalized packet dict."""
    ts = float(getattr(p, "time", time.time()))
    d = {"no": number, "ts": ts, "time": time.strftime("%H:%M:%S", time.localtime(ts)), "src": "", "dst": "",
         "sport": None, "dport": None, "proto": "OTHER", "app": "", "length": len(p), "info": "",
         "tcp_flags": None, "dns_query": "", "http": "", "arp_ip": "", "arp_mac": ""}
    if p.haslayer(ARP):
        a = p[ARP]
        d.update(proto="ARP", src=a.psrc, dst=a.pdst, arp_ip=a.psrc, arp_mac=a.hwsrc,
                 info=f"ARP {'who-has ' + a.pdst if a.op == 1 else a.psrc + ' is-at ' + a.hwsrc}")
        return d
    if p.haslayer(IP):
        d["src"], d["dst"] = p[IP].src, p[IP].dst
    elif IPv6 is not None and p.haslayer(IPv6):
        d["src"], d["dst"] = p[IPv6].src, p[IPv6].dst
    if p.haslayer(TCP):
        t = p[TCP]
        d.update(proto="TCP", sport=int(t.sport), dport=int(t.dport), tcp_flags=int(t.flags))
        d["info"] = f"{t.sport} -> {t.dport} [{t.flags}]"
        d["app"] = APP_PORTS.get(int(t.dport)) or APP_PORTS.get(int(t.sport)) or ""
        if p.haslayer(Raw):
            raw = bytes(p[Raw].load[:2048])
            if raw[:8].split(b" ")[0] in (b"GET", b"POST", b"PUT", b"HEAD", b"DELETE", b"OPTIONS", b"PATCH"):
                txt = raw.decode("latin-1", "replace")
                d["app"], d["http"], d["info"] = "HTTP", txt, txt.split("\r\n", 1)[0][:120]
    elif p.haslayer(UDP):
        u = p[UDP]
        d.update(proto="UDP", sport=int(u.sport), dport=int(u.dport), info=f"{u.sport} -> {u.dport}")
        d["app"] = APP_PORTS.get(int(u.dport)) or APP_PORTS.get(int(u.sport)) or ""
    elif p.haslayer(ICMP):
        d.update(proto="ICMP", info=f"ICMP type {p[ICMP].type}")
    if p.haslayer(DNS) and p.haslayer(DNSQR):
        try:
            q = p[DNSQR].qname.decode("ascii", "replace").rstrip(".")
        except Exception:  # noqa: BLE001
            q = ""
        d["app"], d["dns_query"] = "DNS", q
        d["info"] = f"DNS {'response' if p[DNS].qr else 'query'} {q}"
    return d


def list_interfaces() -> list[dict]:
    """Interfaces with addresses and counters (psutil)."""
    out = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    io = psutil.net_io_counters(pernic=True)
    for name, alist in addrs.items():
        ipv4 = [a.address for a in alist if a.family == socket.AF_INET]
        ipv6 = [a.address.split("%")[0] for a in alist if a.family == socket.AF_INET6]
        mac = [a.address for a in alist if getattr(psutil, "AF_LINK", None) == a.family]
        st = stats.get(name)
        c = io.get(name)
        out.append({"name": name, "ipv4": ", ".join(ipv4), "ipv6": ", ".join(ipv6[:2]),
                    "mac": mac[0] if mac else "", "up": bool(st and st.isup), "speed": st.speed if st else 0,
                    "bytes_sent": c.bytes_sent if c else 0, "bytes_recv": c.bytes_recv if c else 0,
                    "packets_sent": c.packets_sent if c else 0, "packets_recv": c.packets_recv if c else 0})
    return out


def active_connections(watchlist: set[str] | None = None) -> list[dict]:
    """Current TCP/UDP connections with suspicious flags."""
    watchlist = watchlist or set()
    rows = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        conns = []
        for proc in psutil.process_iter(["pid"]):
            try:
                conns.extend(proc.net_connections(kind="inet") if hasattr(proc, "net_connections")
                             else proc.connections(kind="inet"))
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
    names: dict[int, str] = {}
    for c in conns:
        laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else ""
        rip = c.raddr.ip if c.raddr else ""
        rport = c.raddr.port if c.raddr else None
        pid = c.pid or 0
        if pid and pid not in names:
            try:
                names[pid] = psutil.Process(pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                names[pid] = "?"
        reasons = []
        lport = c.laddr.port if c.laddr else None
        if rport in SUSPICIOUS_PORTS:
            reasons.append(f"remote port {rport}: {SUSPICIOUS_PORTS[rport]}")
        if lport in SUSPICIOUS_PORTS and c.status == "LISTEN":
            reasons.append(f"listening on {lport}: {SUSPICIOUS_PORTS[lport]}")
        if rip and rip in watchlist:
            reasons.append("remote IP confirmed malicious (IOC)")
        rows.append({
            "proto": "TCP" if c.type == socket.SOCK_STREAM else "UDP", "local": laddr,
            "remote": f"{rip}:{rport}" if rip else "", "remote_ip": rip, "remote_port": rport,
            "status": c.status if c.status != "NONE" else "", "pid": pid, "process": names.get(pid, ""),
            "external": bool(rip) and not is_private_ip(rip), "suspicious": "; ".join(reasons),
        })
    return rows


class NetworkMonitor:
    """Live monitor running in a background thread."""

    def __init__(self, controller):
        self.c = controller
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.packets: deque = deque(maxlen=2000)
        self.detections: deque = deque(maxlen=500)
        self.seq = 0
        self.engine = "stopped"
        self.interface = ""
        self.error = ""
        self.counters = Counter()
        self._saved = Counter()
        self.bytes_total = 0
        self.started_at = 0.0
        self._pps_window: deque = deque()
        self.analyzer: TrafficAnalyzer | None = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    @staticmethod
    def can_sniff() -> tuple[bool, str]:
        if not HAVE_SCAPY:
            return False, "Scapy not installed (pip install scapy)"
        if not is_admin():
            return False, "Packet sniffing needs root/Administrator (or CAP_NET_RAW)"
        return True, "Scapy live capture available"

    def start(self, interface: str = "", bpf: str = "", prefer_scapy: bool = True) -> str:
        if self.running:
            return self.engine
        self._stop.clear()
        self.error = ""
        self.counters = Counter()
        self._saved = Counter()
        self.bytes_total = 0
        self.packets.clear()
        self.detections.clear()
        self.started_at = time.time()
        try:
            self._io_start = psutil.net_io_counters()
        except Exception:  # noqa: BLE001
            self._io_start = None
        db = self.c.db
        thresholds = {k: db.get_setting(k) for k in ("portscan_threshold", "portscan_window_seconds",
                                                    "synflood_threshold", "icmpflood_threshold",
                                                    "dns_query_length_threshold", "exfil_bytes_threshold")}
        self.analyzer = TrafficAnalyzer(thresholds, watchlist=self.c.watchlist())
        self.interface = interface or "all"
        ok, _ = self.can_sniff()
        if prefer_scapy and ok:
            self.engine = "scapy"
            target = self._run_scapy
            args = (interface or None, bpf or None)
        else:
            self.engine = "psutil"
            target = self._run_psutil
            args = ()
        self._thread = threading.Thread(target=target, args=args, name="NetworkMonitor", daemon=True)
        self._thread.start()
        self._summary_thread = threading.Thread(target=self._summary_loop, daemon=True)
        self._summary_thread.start()
        log.info("Network monitor started engine=%s iface=%s bpf=%s", self.engine, interface, bpf)
        db.add_network_event("monitor_start", description=f"Monitoring started ({self.engine}) on {self.interface}",
                             source=self.engine)
        self.c.events.publish(MONITOR_STATUS, {"module": "network", "running": True, "engine": self.engine})
        return self.engine

    def stop(self) -> None:
        if not self.running:
            return
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=5)
        self._write_summary()
        self.c.db.add_network_event("monitor_stop", description="Monitoring stopped", source=self.engine)
        log.info("Network monitor stopped")
        self.engine = "stopped"
        self._thread = None
        self.c.events.publish(MONITOR_STATUS, {"module": "network", "running": False, "engine": "stopped"})

    # ---------------------------------------------------------- shared
    def _ingest(self, pkt: dict) -> None:
        with self._lock:
            self.seq += 1
            pkt["seq"] = self.seq
            self.packets.append(pkt)
            self.counters[(pkt.get("app") or pkt.get("proto") or "OTHER").upper()] += 1
            self.counters["TOTAL"] += 1
            self.bytes_total += int(pkt.get("length") or 0)
            self._pps_window.append(time.time())
        if self.analyzer is None:
            return
        for det in self.analyzer.process(pkt):
            d = det.as_dict()
            with self._lock:
                self.detections.append(d)
            try:
                self.c.db.add_network_event("detection", pkt.get("app") or pkt.get("proto"), det.src,
                                            pkt.get("sport"), det.dst.split(",")[0], pkt.get("dport"),
                                            pkt.get("length"), det.severity, f"{det.rule}: {det.description}",
                                            self.engine)
            except Exception:  # noqa: BLE001
                log.exception("Failed to store detection")
            self.c.alerts.raise_alert(det.severity, det.rule, det.description, "Network Monitor",
                                      src_ip=det.src, dst_ip=det.dst.split(",")[0])

    def packets_since(self, seq: int) -> list[dict]:
        with self._lock:
            return [p for p in self.packets if p["seq"] > seq]

    def snapshot(self) -> dict:
        now = time.time()
        bytes_total = self.bytes_total
        if self.engine == "psutil" and getattr(self, "_io_start", None) is not None:
            try:
                io = psutil.net_io_counters()
                bytes_total = (io.bytes_sent + io.bytes_recv) - (self._io_start.bytes_sent + self._io_start.bytes_recv)
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            while self._pps_window and now - self._pps_window[0] > 5:
                self._pps_window.popleft()
            return {"engine": self.engine, "running": self.running, "counters": dict(self.counters),
                    "unsaved": dict(self.counters - self._saved),
                    "bytes": bytes_total, "pps": len(self._pps_window) / 5.0,
                    "uptime": int(now - self.started_at) if self.running else 0,
                    "detections": list(self.detections), "error": self.error}

    def _summary_loop(self) -> None:
        while not self._stop.wait(60):
            self._write_summary()

    def _write_summary(self) -> None:
        with self._lock:
            delta = self.counters - self._saved
            self._saved = Counter(self.counters)
        counters = dict(delta)
        if not counters.get("TOTAL"):
            return
        desc = ", ".join(f"{k}={v}" for k, v in sorted(counters.items()) if k != "TOTAL")
        try:
            self.c.db.add_network_event("traffic_summary", "", length=counters.get("TOTAL", 0),
                                        description=f"{counters.get('TOTAL', 0)} packets: {desc}",
                                        source=self.engine)
            for proto, n in counters.items():
                if proto != "TOTAL":
                    self.c.db.add_network_event("protocol_stats", proto, length=n, description=f"{n} packets",
                                                source=self.engine)
        except Exception:  # noqa: BLE001
            log.exception("summary write failed")

    # ---------------------------------------------------------- engines
    def _run_scapy(self, iface, bpf) -> None:
        number = [0]

        def cb(p):
            number[0] += 1
            try:
                self._ingest(scapy_to_dict(p, number[0]))
            except Exception:  # noqa: BLE001
                log.exception("packet processing failed")

        while not self._stop.is_set():
            try:
                sniff(iface=iface, filter=bpf, prn=cb, store=False, timeout=2,
                      stop_filter=lambda _p: self._stop.is_set())
            except Exception as exc:  # noqa: BLE001
                self.error = f"Scapy error: {exc}. Falling back to psutil."
                log.error(self.error)
                self.engine = "psutil"
                self._run_psutil()
                return

    def _run_psutil(self) -> None:
        seen: set[tuple] = set()
        number = 0
        first = True
        while not self._stop.is_set():
            try:
                conns = active_connections()
            except Exception as exc:  # noqa: BLE001
                self.error = f"psutil error: {exc}"
                conns = []
            current = set()
            for c in conns:
                if not c["remote_ip"]:
                    continue
                key = (c["proto"], c["local"], c["remote"])
                current.add(key)
                if key in seen:
                    continue
                number += 1
                lip, _, lport = c["local"].rpartition(":")
                pkt = {"no": number, "ts": time.time(), "time": time.strftime("%H:%M:%S"),
                       "src": lip, "dst": c["remote_ip"], "sport": int(lport) if lport.isdigit() else None,
                       "dport": c["remote_port"], "proto": c["proto"],
                       "app": APP_PORTS.get(c["remote_port"] or 0, ""), "length": 0,
                       "info": f"{'existing' if first else 'new'} connection {c['status']} ({c['process']})",
                       "tcp_flags": None, "dns_query": "", "http": "", "arp_ip": "", "arp_mac": ""}
                self._ingest(pkt)
                if not first:
                    try:
                        self.c.db.add_network_event("connection", c["proto"], lip, pkt["sport"], c["remote_ip"],
                                                    c["remote_port"], None,
                                                    "Medium" if c["suspicious"] else "Info",
                                                    f"New connection by {c['process']} ({c['status']})"
                                                    + (f" - {c['suspicious']}" if c["suspicious"] else ""),
                                                    "psutil")
                    except Exception:  # noqa: BLE001
                        log.exception("store connection failed")
            seen = current | {k for k in seen if k in current}
            first = False
            self._stop.wait(2)
