"""
Pure-Python PCAP / PCAPNG reader and writer.

Used when neither TShark nor Scapy is available so that saved captures can
still be opened and analysed. Decodes Ethernet (incl. VLAN), Linux cooked
(SLL/SLL2), raw IP and BSD loopback link types; IPv4/IPv6; TCP, UDP, ICMP,
ARP; DNS query names; first line / headers of HTTP requests.
"""
from __future__ import annotations

import ipaddress
import socket
import struct
import time
from pathlib import Path

LINKTYPE_NULL, LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_SLL, LINKTYPE_SLL2 = 0, 1, 101, 113, 276
LINKTYPE_IPV4, LINKTYPE_IPV6 = 228, 229

APP_PORTS = {53: "DNS", 80: "HTTP", 8080: "HTTP", 443: "TLS", 22: "SSH", 21: "FTP", 23: "TELNET",
             25: "SMTP", 110: "POP", 143: "IMAP", 67: "DHCP", 68: "DHCP", 123: "NTP", 161: "SNMP",
             445: "SMB", 3389: "RDP", 5353: "MDNS", 1900: "SSDP", 3306: "MYSQL"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")


class PcapError(Exception):
    pass


def _ip4(b: bytes) -> str:
    return socket.inet_ntoa(b)


def _ip6(b: bytes) -> str:
    return str(ipaddress.IPv6Address(b))


def _mac(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)


def parse_dns_qname(payload: bytes) -> str:
    """Extract the first question name of a DNS message."""
    if len(payload) < 13:
        return ""
    i, labels = 12, []
    try:
        while i < len(payload) and len(labels) < 64:
            ln = payload[i]
            if ln == 0:
                break
            if ln & 0xC0:
                break
            labels.append(payload[i + 1:i + 1 + ln].decode("ascii", "replace"))
            i += 1 + ln
    except IndexError:
        return ""
    return ".".join(labels)


def decode_packet(data: bytes, linktype: int, ts: float, number: int) -> dict:
    pkt = {"no": number, "ts": ts, "time": time.strftime("%H:%M:%S", time.localtime(ts)),
           "src": "", "dst": "", "sport": None, "dport": None, "proto": "OTHER", "app": "",
           "length": len(data), "info": "", "tcp_flags": None, "dns_query": "", "http": "",
           "arp_ip": "", "arp_mac": ""}
    try:
        ethertype, off = None, 0
        if linktype == LINKTYPE_ETHERNET:
            if len(data) < 14:
                return pkt
            ethertype = struct.unpack("!H", data[12:14])[0]
            off = 14
            while ethertype in (0x8100, 0x88A8) and len(data) >= off + 4:
                ethertype = struct.unpack("!H", data[off + 2:off + 4])[0]
                off += 4
        elif linktype == LINKTYPE_SLL:
            ethertype = struct.unpack("!H", data[14:16])[0]
            off = 16
        elif linktype == LINKTYPE_SLL2:
            ethertype = struct.unpack("!H", data[0:2])[0]
            off = 20
        elif linktype in (LINKTYPE_RAW, LINKTYPE_IPV4, LINKTYPE_IPV6):
            ethertype = 0x0800 if (data[0] >> 4) == 4 else 0x86DD
        elif linktype == LINKTYPE_NULL:
            fam = struct.unpack("<I", data[:4])[0]
            ethertype = 0x0800 if fam == 2 else 0x86DD
            off = 4
        else:
            pkt["info"] = f"Unsupported link type {linktype}"
            return pkt

        if ethertype == 0x0806 and len(data) >= off + 28:      # ARP
            op = struct.unpack("!H", data[off + 6:off + 8])[0]
            smac, sip = data[off + 8:off + 14], data[off + 14:off + 18]
            tip = data[off + 24:off + 28]
            pkt.update(proto="ARP", src=_ip4(sip), dst=_ip4(tip), arp_ip=_ip4(sip), arp_mac=_mac(smac))
            pkt["info"] = (f"Who has {_ip4(tip)}? Tell {_ip4(sip)}" if op == 1
                           else f"{_ip4(sip)} is at {_mac(smac)}")
            return pkt

        if ethertype == 0x0800:                                # IPv4
            ihl = (data[off] & 0x0F) * 4
            proto_num = data[off + 9]
            pkt["src"], pkt["dst"] = _ip4(data[off + 12:off + 16]), _ip4(data[off + 16:off + 20])
            l4 = off + ihl
        elif ethertype == 0x86DD:                              # IPv6
            proto_num = data[off + 6]
            pkt["src"], pkt["dst"] = _ip6(data[off + 8:off + 24]), _ip6(data[off + 24:off + 40])
            l4 = off + 40
        else:
            pkt["info"] = f"Ethertype 0x{ethertype:04x}"
            return pkt

        if proto_num == 6 and len(data) >= l4 + 20:            # TCP
            sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
            doff = (data[l4 + 12] >> 4) * 4
            flags = data[l4 + 13] | ((data[l4 + 12] & 0x01) << 8)
            payload = data[l4 + doff:]
            pkt.update(proto="TCP", sport=sport, dport=dport, tcp_flags=flags)
            pkt["info"] = f"{sport} -> {dport} [{tcp_flag_str(flags)}]"
            if payload.startswith(HTTP_METHODS):
                head = payload[:2048].decode("latin-1", "replace")
                pkt["app"] = "HTTP"
                pkt["http"] = head
                pkt["info"] = head.split("\r\n", 1)[0][:120]
            elif payload.startswith(b"HTTP/1."):
                pkt["app"] = "HTTP"
                pkt["info"] = payload[:60].decode("latin-1", "replace").split("\r\n", 1)[0]
            else:
                pkt["app"] = APP_PORTS.get(dport) or APP_PORTS.get(sport) or ""
                if pkt["app"] in ("HTTP",) and not payload:
                    pkt["app"] = ""
        elif proto_num == 17 and len(data) >= l4 + 8:          # UDP
            sport, dport = struct.unpack("!HH", data[l4:l4 + 4])
            payload = data[l4 + 8:]
            pkt.update(proto="UDP", sport=sport, dport=dport, info=f"{sport} -> {dport}")
            if 53 in (sport, dport) or 5353 in (sport, dport):
                q = parse_dns_qname(payload)
                pkt["app"] = "DNS"
                pkt["dns_query"] = q
                is_resp = len(payload) > 2 and payload[2] & 0x80
                pkt["info"] = f"DNS {'response' if is_resp else 'query'} {q}"
            else:
                pkt["app"] = APP_PORTS.get(dport) or APP_PORTS.get(sport) or ""
        elif proto_num in (1, 58) and len(data) > l4 + 1:      # ICMP / ICMPv6
            itype = data[l4]
            pkt.update(proto="ICMP" if proto_num == 1 else "ICMPV6")
            names = {0: "Echo reply", 8: "Echo request", 3: "Destination unreachable", 11: "Time exceeded",
                     128: "Echo request", 129: "Echo reply"}
            pkt["info"] = names.get(itype, f"type {itype}")
        else:
            pkt["info"] = f"IP protocol {proto_num}"
    except (struct.error, IndexError, ValueError, OSError):
        pkt["info"] = pkt["info"] or "Malformed packet"
    return pkt


def tcp_flag_str(flags: int) -> str:
    names = [(0x02, "SYN"), (0x10, "ACK"), (0x01, "FIN"), (0x04, "RST"), (0x08, "PSH"), (0x20, "URG")]
    return ",".join(n for bit, n in names if flags & bit) or "none"


def read_pcap(path: str | Path, limit: int = 200_000) -> list[dict]:
    """Read classic pcap or pcapng file and return normalized packet dicts."""
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise PcapError("File too small to be a capture file")
    magic = data[:4]
    if magic == b"\x0a\x0d\x0d\x0a":
        return _read_pcapng(data, limit)
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise PcapError("Not a pcap/pcapng file (unknown magic number)")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    off, out, n = 24, [], 0
    while off + 16 <= len(data) and n < limit:
        sec, frac, incl, _orig = struct.unpack(endian + "IIII", data[off:off + 16])
        off += 16
        pkt_data = data[off:off + incl]
        off += incl
        n += 1
        ts = sec + frac / (1e9 if nano else 1e6)
        out.append(decode_packet(pkt_data, linktype, ts, n))
    return out


def _read_pcapng(data: bytes, limit: int) -> list[dict]:
    off, out, n = 0, [], 0
    endian = "<"
    interfaces: list[tuple[int, float]] = []   # (linktype, ts_resolution)
    while off + 12 <= len(data) and n < limit:
        btype = struct.unpack(endian + "I", data[off:off + 4])[0]
        if btype == 0x0A0D0D0A:
            bom = data[off + 8:off + 12]
            endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
            interfaces = []
        blen = struct.unpack(endian + "I", data[off + 4:off + 8])[0]
        if blen < 12 or off + blen > len(data):
            break
        body = data[off + 8:off + blen - 4]
        if btype == 1:                                  # Interface Description Block
            linktype = struct.unpack(endian + "H", body[0:2])[0]
            res = 1e-6
            opt = 8
            while opt + 4 <= len(body):
                code, olen = struct.unpack(endian + "HH", body[opt:opt + 4])
                if code == 0:
                    break
                if code == 9 and olen >= 1:
                    v = body[opt + 4]
                    res = 2 ** -(v & 0x7F) if v & 0x80 else 10 ** -v
                opt += 4 + ((olen + 3) & ~3)
            interfaces.append((linktype, res))
        elif btype == 6 and len(body) >= 20:            # Enhanced Packet Block
            iface, hi, lo, cap, _orig = struct.unpack(endian + "IIIII", body[:20])
            lt, res = interfaces[iface] if iface < len(interfaces) else (LINKTYPE_ETHERNET, 1e-6)
            ts = ((hi << 32) | lo) * res
            n += 1
            out.append(decode_packet(body[20:20 + cap], lt, ts, n))
        elif btype == 3 and len(body) >= 4:             # Simple Packet Block
            lt = interfaces[0][0] if interfaces else LINKTYPE_ETHERNET
            n += 1
            out.append(decode_packet(body[4:], lt, time.time(), n))
        off += blen
    return out


def write_pcap(path: str | Path, frames: list[tuple[float, bytes]], linktype: int = LINKTYPE_ETHERNET) -> None:
    """Write raw frames to a classic little-endian pcap file."""
    with open(path, "wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, linktype))
        for ts, frame in frames:
            sec = int(ts)
            usec = int((ts - sec) * 1e6)
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)
