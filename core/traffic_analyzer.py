"""
Traffic analysis / detection engine shared by the live network monitor
(Scapy / psutil), TShark live capture and offline PCAP analysis.

Input is a *normalized packet dict*:
    {ts, src, dst, sport, dport, proto (transport: TCP/UDP/ICMP/ARP/OTHER),
     app (application protocol: DNS/HTTP/TLS/... or ""), length, info,
     tcp_flags, dns_query, http, arp_ip, arp_mac}
"""
from __future__ import annotations

import math
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

from core.config import SUSPICIOUS_PORTS

TCP_SYN = 0x02
TCP_ACK = 0x10
TCP_RST = 0x04

CLEARTEXT_PORTS = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 513: "rlogin", 512: "rexec"}


@dataclass
class Detection:
    rule: str
    severity: str
    src: str
    dst: str
    description: str
    ts: float = field(default_factory=time.time)

    def as_dict(self) -> dict:
        return {"rule": self.rule, "severity": self.severity, "src": self.src, "dst": self.dst,
                "description": self.description,
                "time": time.strftime("%H:%M:%S", time.localtime(self.ts))}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def base_domain(name: str) -> str:
    parts = name.strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else name


class TrafficAnalyzer:
    def __init__(self, thresholds: dict | None = None, watchlist: set[str] | None = None):
        t = thresholds or {}
        self.portscan_threshold = int(t.get("portscan_threshold", 20))
        self.portscan_window = int(t.get("portscan_window_seconds", 60))
        self.syn_threshold = int(t.get("synflood_threshold", 200))
        self.icmp_threshold = int(t.get("icmpflood_threshold", 100))
        self.dns_len_threshold = int(t.get("dns_query_length_threshold", 50))
        self.exfil_threshold = int(t.get("exfil_bytes_threshold", 50 * 1024 * 1024))
        self.flood_window = 10
        self.watchlist = set(watchlist or ())
        self.reset()

    def reset(self) -> None:
        self.ports_by_src: dict[str, deque] = defaultdict(deque)        # (ts, dst, dport)
        self.syn_by_pair: dict[tuple, deque] = defaultdict(deque)
        self.icmp_by_src: dict[str, deque] = defaultdict(deque)
        self.dns_subs: dict[str, deque] = defaultdict(deque)           # base domain -> (ts, sub)
        self.bytes_by_pair: dict[tuple, deque] = defaultdict(deque)    # (ts, len)
        self.arp_table: dict[str, str] = {}
        self._last_fired: dict[tuple, float] = {}
        self.stats = {"packets": 0, "bytes": 0, "protocols": Counter(), "talkers": Counter(),
                      "conversations": Counter(), "dst_ports": Counter(), "dns_queries": Counter()}

    # ------------------------------------------------------------ helpers
    def _fire(self, out: list, rule: str, severity: str, src: str, dst: str, desc: str, ts: float,
              cooldown: int = 60) -> None:
        key = (rule, src, dst if rule not in ("Port Scan", "ICMP Flood", "DNS Tunneling", "DNS Exfiltration") else "")
        last = self._last_fired.get(key)
        if last is not None and ts - last < cooldown:
            return
        self._last_fired[key] = ts
        out.append(Detection(rule, severity, src, dst, desc, ts))

    @staticmethod
    def _trim(dq: deque, now: float, window: float) -> None:
        while dq and now - dq[0][0] > window:
            dq.popleft()

    # ------------------------------------------------------------ main API
    def process(self, pkt: dict) -> list[Detection]:
        out: list[Detection] = []
        ts = float(pkt.get("ts") or time.time())
        src = pkt.get("src") or ""
        dst = pkt.get("dst") or ""
        proto = (pkt.get("proto") or "OTHER").upper()
        length = int(pkt.get("length") or 0)
        sport = pkt.get("sport")
        dport = pkt.get("dport")

        st = self.stats
        st["packets"] += 1
        st["bytes"] += length
        st["protocols"][(pkt.get("app") or proto).upper()] += 1
        if src:
            st["talkers"][src] += 1
        if src and dst:
            st["conversations"][(src, dst)] += 1
        if dport:
            st["dst_ports"][dport] += 1

        # 1. Watchlist (IPs confirmed malicious by the IOC analyzer)
        for ip in (src, dst):
            if ip and ip in self.watchlist:
                self._fire(out, "Watchlisted IP", "High", src, dst,
                           f"Traffic with IP confirmed malicious by threat intel: {ip}", ts, cooldown=300)

        # 2. Suspicious ports
        for p in (dport, sport):
            if p in SUSPICIOUS_PORTS:
                self._fire(out, "Suspicious Port", "Medium", src, dst,
                           f"{proto} traffic on port {p} ({SUSPICIOUS_PORTS[p]}) {src}:{sport} -> {dst}:{dport}",
                           ts, cooldown=300)
                break

        # 3. Cleartext protocols
        tflags = pkt.get("tcp_flags")
        is_probe = tflags is not None and tflags & TCP_SYN and not tflags & TCP_ACK and not pkt.get("http")
        if dport in CLEARTEXT_PORTS and proto == "TCP" and not (is_probe and self.ports_by_src.get(src)
                                                                and len(self.ports_by_src[src]) > 5):
            self._fire(out, "Cleartext Protocol", "Low", src, dst,
                       f"{CLEARTEXT_PORTS[dport]} session {src} -> {dst}:{dport} (credentials may be exposed)",
                       ts, cooldown=600)
        http = pkt.get("http") or ""
        if "authorization: basic" in http.lower():
            self._fire(out, "Cleartext Credentials", "Medium", src, dst,
                       f"HTTP Basic authentication sent unencrypted {src} -> {dst}", ts, cooldown=300)

        flags = pkt.get("tcp_flags")
        # 4. Port scan (SYN-only TCP or UDP probes to many distinct ports)
        udp_probe = proto == "UDP" and int(dport or 0) < 49152 and int(sport or 0) >= 1024
        if src and dport and (udp_probe or (flags is not None and flags & TCP_SYN and not flags & TCP_ACK)):
            dq = self.ports_by_src[src]
            dq.append((ts, dst, dport))
            self._trim(dq, ts, self.portscan_window)
            distinct = {(d, p) for _, d, p in dq}
            if len(distinct) >= self.portscan_threshold:
                targets = {d for d, _ in distinct}
                self._fire(out, "Port Scan", "High", src, ",".join(sorted(targets))[:60],
                           f"{src} probed {len(distinct)} ports on {len(targets)} host(s) in "
                           f"{self.portscan_window}s", ts, cooldown=120)

        # 5. SYN flood
        if flags is not None and flags & TCP_SYN and not flags & TCP_ACK and src and dst:
            dq = self.syn_by_pair[(src, dst)]
            dq.append((ts,))
            self._trim(dq, ts, self.flood_window)
            if len(dq) >= self.syn_threshold:
                self._fire(out, "SYN Flood", "Critical", src, dst,
                           f"{len(dq)} SYN packets from {src} to {dst} in {self.flood_window}s (possible DoS)",
                           ts, cooldown=120)

        # 6. ICMP flood
        if proto in ("ICMP", "ICMPV6") and src:
            dq = self.icmp_by_src[src]
            dq.append((ts,))
            self._trim(dq, ts, self.flood_window)
            if len(dq) >= self.icmp_threshold:
                self._fire(out, "ICMP Flood", "Medium", src, dst,
                           f"{len(dq)} ICMP packets from {src} in {self.flood_window}s", ts, cooldown=120)

        # 7. DNS tunneling heuristics
        q = (pkt.get("dns_query") or "").strip(".").lower()
        if q:
            st["dns_queries"][q] += 1
            labels = q.split(".")
            sub = ".".join(labels[:-2])
            longest = max((len(x) for x in labels), default=0)
            if len(q) > self.dns_len_threshold or longest > 40 or (len(sub) > 20 and shannon_entropy(sub) > 4.0):
                self._fire(out, "DNS Tunneling", "Medium", src, dst,
                           f"Unusually long/high-entropy DNS query from {src}: {q[:90]}", ts, cooldown=120)
            b = base_domain(q)
            dq = self.dns_subs[b]
            dq.append((ts, sub))
            self._trim(dq, ts, 60)
            uniq = {s for _, s in dq if s}
            if len(uniq) >= 30:
                self._fire(out, "DNS Exfiltration", "High", src, dst,
                           f"{len(uniq)} unique subdomains of {b} queried in 60s (possible DNS exfiltration)",
                           ts, cooldown=300)

        # 8. ARP spoofing
        arp_ip, arp_mac = pkt.get("arp_ip"), pkt.get("arp_mac")
        if arp_ip and arp_mac:
            known = self.arp_table.get(arp_ip)
            if known and known != arp_mac:
                self._fire(out, "ARP Spoofing", "High", arp_ip, "",
                           f"IP {arp_ip} moved from MAC {known} to {arp_mac} (possible ARP poisoning)", ts,
                           cooldown=300)
            self.arp_table[arp_ip] = arp_mac

        # 9. Large data transfer (exfiltration heuristic)
        if src and dst and length:
            dq = self.bytes_by_pair[(src, dst)]
            dq.append((ts, length))
            self._trim(dq, ts, 60)
            total = sum(x[1] for x in dq)
            if total >= self.exfil_threshold:
                self._fire(out, "Large Data Transfer", "Medium", src, dst,
                           f"{total / 1048576:.1f} MB sent from {src} to {dst} within 60s", ts, cooldown=600)
        return out

    def analyze_packets(self, packets: list[dict]) -> tuple[dict, list[Detection]]:
        """Offline analysis of a list of packets (PCAP)."""
        self.reset()
        detections: list[Detection] = []
        for p in packets:
            detections.extend(self.process(p))
        return self.summary(), detections

    def summary(self) -> dict:
        st = self.stats
        return {
            "packets": st["packets"],
            "bytes": st["bytes"],
            "protocols": dict(st["protocols"].most_common()),
            "top_talkers": st["talkers"].most_common(10),
            "top_conversations": [(f"{a} -> {b}", c) for (a, b), c in st["conversations"].most_common(10)],
            "top_dst_ports": st["dst_ports"].most_common(10),
            "top_dns_queries": st["dns_queries"].most_common(10),
        }
