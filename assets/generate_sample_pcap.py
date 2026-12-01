"""
Generate assets/sample_traffic.pcap - a synthetic capture used to demonstrate
the Wireshark Analyzer without needing live traffic or root privileges.

Contains: normal web/DNS browsing, a TCP SYN port scan, a DNS tunneling
pattern, an ICMP flood, a Metasploit-port (4444) session, HTTP Basic auth in
cleartext, a Telnet session and an ARP spoofing attempt.

Run:  python assets/generate_sample_pcap.py
"""
from __future__ import annotations

import random
import socket
import struct
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from integrations.pcap_parser import write_pcap  # noqa: E402

MAC_A = bytes.fromhex("080027aaaaaa")
MAC_B = bytes.fromhex("080027bbbbbb")
MAC_GW = bytes.fromhex("52540012ab01")
MAC_EVIL = bytes.fromhex("deadbeef0001")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return ~s & 0xFFFF


def eth(dst, src, etype, payload):
    return dst + src + struct.pack("!H", etype) + payload


def ipv4(src, dst, proto, payload, ident=0):
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), ident, 0x4000, 64, proto, 0,
                      socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    return hdr + payload


def tcp(sport, dport, flags, payload=b"", seq=1000):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, flags, 64240, 0, 0) + payload


def udp(sport, dport, payload):
    return struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload


def dns_query(name: str, qid: int = 0x1234) -> bytes:
    q = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + q + struct.pack("!HH", 1, 1)


def icmp_echo(seq):
    body = struct.pack("!BBHHH", 8, 0, 0, 0x42, seq) + b"x" * 32
    return body[:2] + struct.pack("!H", checksum(body)) + body[4:]


def arp_reply(sender_mac, sender_ip, target_mac, target_ip):
    return struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 2, sender_mac, socket.inet_aton(sender_ip), target_mac,
                       socket.inet_aton(target_ip))


def build(path: Path) -> int:
    random.seed(42)
    t = time.time() - 600
    frames = []

    def add(frame, dt=0.01):
        nonlocal t
        t += dt
        frames.append((t, frame))

    client, server, gw = "192.168.56.101", "192.168.56.20", "192.168.56.1"
    attacker, c2 = "192.168.56.66", "185.220.101.45"

    # normal browsing
    for name in ("www.example.com", "update.microsoft.com", "github.com"):
        add(eth(MAC_GW, MAC_A, 0x0800, ipv4(client, "8.8.8.8", 17, udp(53000, 53, dns_query(name)))))
    req = b"GET /index.html HTTP/1.1\r\nHost: intranet.local\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
    add(eth(MAC_B, MAC_A, 0x0800, ipv4(client, server, 6, tcp(50500, 80, 0x02))))
    add(eth(MAC_B, MAC_A, 0x0800, ipv4(client, server, 6, tcp(50500, 80, 0x18, req))))
    # HTTP basic auth in cleartext
    req = (b"GET /admin/ HTTP/1.1\r\nHost: intranet.local\r\nAuthorization: Basic YWRtaW46cGFzc3dvcmQ=\r\n\r\n")
    add(eth(MAC_B, MAC_A, 0x0800, ipv4(client, server, 6, tcp(50501, 80, 0x18, req))))
    # Telnet
    add(eth(MAC_B, MAC_A, 0x0800, ipv4(client, server, 6, tcp(50600, 23, 0x02))))
    # SYN port scan from attacker
    for port in list(range(1, 60)) + [80, 443, 445, 3389, 8080]:
        add(eth(MAC_B, MAC_EVIL, 0x0800, ipv4(attacker, server, 6, tcp(61000, port, 0x02))), 0.003)
    # DNS tunneling
    for i in range(35):
        chunk = "".join(random.choice("abcdef0123456789") for _ in range(48))
        add(eth(MAC_GW, MAC_A, 0x0800, ipv4(client, "8.8.8.8", 17,
                                            udp(53001 + i, 53, dns_query(f"{chunk}.{i}.exfil-tunnel.xyz")))), 0.2)
    # ICMP flood
    for i in range(120):
        add(eth(MAC_B, MAC_EVIL, 0x0800, ipv4(attacker, server, 1, icmp_echo(i))), 0.005)
    # Reverse shell on 4444
    add(eth(MAC_GW, MAC_A, 0x0800, ipv4(client, c2, 6, tcp(51515, 4444, 0x02))))
    add(eth(MAC_GW, MAC_A, 0x0800, ipv4(client, c2, 6, tcp(51515, 4444, 0x18, b"whoami\n"))))
    # ARP spoofing: gateway IP announced by two different MACs
    add(eth(MAC_A, MAC_GW, 0x0806, arp_reply(MAC_GW, gw, MAC_A, client)))
    add(eth(MAC_A, MAC_EVIL, 0x0806, arp_reply(MAC_EVIL, gw, MAC_A, client)))
    write_pcap(path, frames)
    return len(frames)


if __name__ == "__main__":
    out = Path(__file__).resolve().parent / "sample_traffic.pcap"
    n = build(out)
    print(f"Wrote {n} packets to {out}")
