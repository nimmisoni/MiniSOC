"""
Wireshark / TShark integration.

* Lists capture interfaces (tshark -D)
* Live capture to a PCAP file while streaming decoded packet fields
* Offline PCAP analysis (tshark -r), with fallback to Scapy or the built-in
  pure-Python parser when TShark is not installed.
"""
from __future__ import annotations

import threading
import time
from pathlib import Path
from typing import Callable

from core.logger import get_logger
from core.tool_manager import ToolManager
from integrations import pcap_parser

log = get_logger("tshark")

FIELDS = [
    "frame.number", "frame.time_epoch", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "frame.protocols",
    "frame.len", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport", "tcp.flags", "dns.qry.name",
    "http.request.method", "http.host", "http.request.uri", "http.response.code", "icmp.type",
    "arp.src.proto_ipv4", "arp.src.hw_mac", "arp.dst.proto_ipv4", "http.authorization", "tls.handshake.extensions_server_name",
]

PROTO_PRIORITY = ["http", "tls", "ssl", "dns", "mdns", "dhcp", "bootp", "ssh", "ftp", "telnet", "smtp", "pop",
                  "imap", "smb", "smb2", "rdp", "ntp", "snmp", "ssdp", "quic", "icmpv6", "icmp", "arp", "tcp",
                  "udp"]
TRANSPORT = {"tcp": "TCP", "udp": "UDP", "icmp": "ICMP", "icmpv6": "ICMPV6", "arp": "ARP"}


def _int(v: str):
    try:
        return int(v, 0) if v else None
    except ValueError:
        return None


ACTIVE_FIELDS = list(FIELDS)   # fields not supported by the installed TShark are removed at runtime


def parse_fields_line(line: str) -> dict | None:
    parts = line.split("\t")
    if len(parts) < 8 or not parts[0].strip().isdigit():
        return None
    f = {k: "" for k in FIELDS}
    f.update(zip(ACTIVE_FIELDS, parts))
    chain = [p for p in f["frame.protocols"].split(":") if p]
    transport = next((TRANSPORT[p] for p in reversed(chain) if p in TRANSPORT), "OTHER")
    app = ""
    for p in PROTO_PRIORITY:
        if p in chain and p not in TRANSPORT:
            app = {"ssl": "TLS", "bootp": "DHCP"}.get(p, p.upper())
            break
    try:
        ts = float(f["frame.time_epoch"])
    except ValueError:
        ts = time.time()
    src = f["ip.src"] or f["ipv6.src"] or f["arp.src.proto_ipv4"]
    dst = f["ip.dst"] or f["ipv6.dst"] or f["arp.dst.proto_ipv4"]
    sport = _int(f["tcp.srcport"]) or _int(f["udp.srcport"])
    dport = _int(f["tcp.dstport"]) or _int(f["udp.dstport"])
    flags = _int(f["tcp.flags"])
    info = ""
    http_text = ""
    if f["http.request.method"]:
        info = f"{f['http.request.method']} {f['http.host']}{f['http.request.uri']}"
        http_text = info + ("\r\nAuthorization: " + f["http.authorization"] if f["http.authorization"] else "")
    elif f["http.response.code"]:
        info = f"HTTP response {f['http.response.code']}"
    elif f["dns.qry.name"]:
        info = f"DNS {f['dns.qry.name']}"
    elif f["tls.handshake.extensions_server_name"]:
        info = f"TLS Client Hello SNI={f['tls.handshake.extensions_server_name']}"
    elif transport == "ARP":
        info = f"ARP {src} is at {f['arp.src.hw_mac']}"
    elif transport.startswith("ICMP"):
        info = f"ICMP type {f['icmp.type']}"
    elif transport == "TCP":
        info = f"{sport} -> {dport} [{pcap_parser.tcp_flag_str(flags or 0)}]"
    elif transport == "UDP":
        info = f"{sport} -> {dport}"
    return {
        "no": int(f["frame.number"]), "ts": ts, "time": time.strftime("%H:%M:%S", time.localtime(ts)),
        "src": src, "dst": dst, "sport": sport, "dport": dport, "proto": transport, "app": app,
        "length": _int(f["frame.len"]) or 0, "info": info, "tcp_flags": flags, "dns_query": f["dns.qry.name"],
        "http": http_text, "arp_ip": f["arp.src.proto_ipv4"], "arp_mac": f["arp.src.hw_mac"],
        "protocols": f["frame.protocols"],
    }


def _field_args() -> list[str]:
    args = ["-T", "fields", "-E", "separator=/t", "-E", "occurrence=f"]
    for fld in ACTIVE_FIELDS:
        args += ["-e", fld]
    return args


class TSharkIntegration:
    def __init__(self, tools: ToolManager):
        self.tools = tools
        self._cancel = threading.Event()
        self.running = False
        self._fields_checked = False

    def ensure_fields(self) -> None:
        """Drop display fields that the installed TShark version does not know."""
        if self._fields_checked or not self.available:
            return
        from core.config import SAMPLE_PCAP_PATH
        if not SAMPLE_PCAP_PATH.exists():
            self._fields_checked = True
            return
        for _ in range(3):
            res = self.tools.run("tshark", ["-r", str(SAMPLE_PCAP_PATH), "-c", "1", *_field_args()], timeout=30)
            if "aren't valid" not in res.stderr and "isn't valid" not in res.stderr:
                break
            bad = {ln.strip() for ln in res.stderr.splitlines() if ln.startswith(("\t", " "))}
            bad &= set(ACTIVE_FIELDS)
            if not bad:
                break
            log.warning("TShark does not support fields %s - removing", bad)
            for b in bad:
                ACTIVE_FIELDS.remove(b)
        self._fields_checked = True

    @property
    def available(self) -> bool:
        return self.tools.is_available("tshark")

    _EXTCAP = ("etwdump", "ciscodump", "randpkt", "sshdump", "udpdump", "wifidump", "androiddump", "dpauxmon",
               "sdjournal", "falcodump")

    @staticmethod
    def friendly(label: str, name: str) -> str:
        """'\\Device\\NPF_{GUID} (Wi-Fi)' -> 'Wi-Fi'."""
        rest = label[len(name):].strip() if label.startswith(name) else ""
        if rest.startswith("(") and rest.endswith(")"):
            rest = rest[1:-1].strip()
        if "loopback" in (rest or name).lower():
            return "Loopback (this PC only)"
        return rest or name

    def list_interfaces(self) -> list[tuple[str, str]]:
        """Return [(capture_name, simple display name)], busiest real adapter first."""
        res = self.tools.run("tshark", ["-D"], timeout=20)
        out = []
        for line in res.stdout.splitlines():
            line = line.strip()
            if not line or "." not in line:
                continue
            num, rest = line.split(".", 1)
            if not num.strip().isdigit():
                continue
            rest = rest.strip()
            name = rest.split(" ")[0]
            if name.lower() in self._EXTCAP:
                continue
            out.append((name, self.friendly(rest, name)))
        if not out and res.stderr:
            raise RuntimeError(res.stderr.strip()[:400])
        self._names = dict(out)
        try:
            import psutil
            io = psutil.net_io_counters(pernic=True)
            stats = psutil.net_if_stats()
        except Exception:  # noqa: BLE001
            io, stats = {}, {}

        def rank(item):
            label = item[1]
            st = stats.get(label)
            traffic = io[label].bytes_recv + io[label].bytes_sent if label in io else 0
            up = bool(st and st.isup)
            virtual = any(k in label.lower() for k in ("loopback", "vethernet", "virtual", "vmware", "bluetooth",
                                                       "local area connection*", "wsl", "hyper-v", "npcap"))
            return (not up, virtual, -traffic, label.lower())
        return sorted(out, key=rank)

    def display_name(self, name: str) -> str:
        names = getattr(self, "_names", None) or {}
        if name not in names:
            try:
                self.list_interfaces()
                names = self._names
            except Exception:  # noqa: BLE001
                return name
        return names.get(name, name)

    def capture(self, interface: str, out_file: str, capture_filter: str = "", duration: int = 0,
                packet_limit: int = 0, on_packet: Callable[[dict], None] | None = None,
                on_status: Callable[[str], None] | None = None, max_duration: int = 3600):
        """Blocking live capture (run in a worker thread). Stop with stop()."""
        self._cancel.clear()
        self.running = True
        try:
            self.ensure_fields()
        except Exception:  # noqa: BLE001
            log.exception("Field check failed")
        args = ["-i", interface, "-l", "-n", "-P", "-F", "pcap", "-w", out_file]
        if capture_filter:
            args += ["-f", capture_filter]
        if duration:
            args += ["-a", f"duration:{duration}"]
        if packet_limit:
            args += ["-c", str(packet_limit)]
        args += _field_args()

        def handle(line: str):
            pkt = parse_fields_line(line)
            if pkt and on_packet:
                on_packet(pkt)

        def handle_err(line: str):
            if on_status and line.strip():
                on_status(line.strip())

        try:
            res = self.tools.run("tshark", args, timeout=(duration + 30) if duration else max_duration,
                                 on_line=handle, cancel_event=self._cancel, graceful_stop=True,
                                 on_stderr_line=handle_err)
        finally:
            self.running = False
        return res

    def stop(self) -> None:
        self._cancel.set()

    def read_pcap(self, path: str, display_filter: str = "", limit: int = 100_000,
                  on_status: Callable[[str], None] | None = None) -> tuple[list[dict], str]:
        """Return (packets, engine_used)."""
        if not Path(path).is_file():
            raise FileNotFoundError(path)
        if self.available:
            self.ensure_fields()
            args = ["-r", path, "-n"]
            if display_filter:
                args += ["-Y", display_filter]
            if limit:
                args += ["-c", str(limit)]
            args += _field_args()
            res = self.tools.run("tshark", args, timeout=600)
            pkts = [p for p in (parse_fields_line(x) for x in res.stdout.splitlines()) if p]
            if pkts or res.returncode == 0:
                return pkts, "TShark"
            if on_status:
                on_status(f"TShark failed ({res.stderr.strip()[:200]}), falling back")
        try:
            from scapy.utils import rdpcap  # type: ignore
            from integrations.network_capture import scapy_to_dict
            packets = rdpcap(path, count=limit or -1)
            return [scapy_to_dict(p, i + 1) for i, p in enumerate(packets)], "Scapy"
        except ImportError:
            pass
        except Exception as exc:  # noqa: BLE001
            log.warning("Scapy read failed: %s", exc)
        return pcap_parser.read_pcap(path, limit=limit), "Built-in parser"
