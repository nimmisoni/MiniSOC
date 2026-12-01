"""
Nmap integration (subprocess + XML parsing).

MiniSOC runs nmap directly with a structured argument list and parses its
XML output (-oX). This is exactly what python-nmap does internally, but it
lets us stream live progress to the GUI and cancel running scans.
"""
from __future__ import annotations

import os
import tempfile
import threading
import xml.etree.ElementTree as ET
from typing import Callable

from core.config import RISKY_SERVICE_PORTS
from core.tool_manager import ToolManager, is_admin
from core.validators import validate_ports, validate_scan_target

PROFILES: dict[str, dict] = {
    "Host Discovery (ping sweep)": {"args": ["-sn"], "root": False, "ports": False},
    "Quick Scan (top 100 TCP)": {"args": ["-F"], "root": False, "ports": False},
    "TCP Port Scan (top 1000)": {"args": [], "root": False, "ports": True},
    "Full TCP Scan (1-65535)": {"args": ["-p-"], "root": False, "ports": False},
    "Service & Version Detection": {"args": ["-sV", "--version-light"], "root": False, "ports": True},
    "OS Detection": {"args": ["-O", "--osscan-guess"], "root": True, "ports": True},
    "Aggressive (-A)": {"args": ["-A"], "root": True, "ports": True},
    "UDP Top 50": {"args": ["-sU", "--top-ports", "50"], "root": True, "ports": False},
}
TIMINGS = ["T2 (polite)", "T3 (normal)", "T4 (fast)"]


class NmapScanner:
    def __init__(self, tools: ToolManager):
        self.tools = tools
        self.cancel_event = threading.Event()

    def build_args(self, target: str, profile: str, ports: str = "", timing: str = "T3 (normal)",
                   skip_ping: bool = False, extra_scripts: bool = False) -> tuple[list[str], list[str]]:
        """Return (args, warnings). Raises ValidationError on bad input."""
        target = validate_scan_target(target)
        ports = validate_ports(ports)
        spec = PROFILES.get(profile)
        if spec is None:
            raise ValueError(f"Unknown profile {profile}")
        warnings = []
        root = is_admin()
        args = list(spec["args"])
        if spec["root"] and not root:
            if "-O" in args or "-A" in args:
                warnings.append("OS detection needs root/Administrator - falling back to service detection.")
                args = ["-sV", "--version-light"] if "-O" in args else ["-sV", "-sC"]
            elif "-sU" in args:
                warnings.append("UDP scanning needs root/Administrator - using TCP connect scan instead.")
                args = ["-F"]
        if not root and "-sn" not in args:
            args.insert(0, "-sT")           # TCP connect scan works unprivileged
        if ports and spec["ports"]:
            args += ["-p", ports]
        if extra_scripts and "-A" not in args and "-sn" not in args:
            args += ["-sC"]
        t = timing.split(" ")[0] if timing else "T3"
        if t in ("T2", "T3", "T4"):
            args.append(f"-{t}")
        if skip_ping and "-sn" not in args:
            args.append("-Pn")
        args += ["-v", "--stats-every", "10s", "--reason"]
        return args + ["--", target], warnings

    def scan(self, target: str, profile: str, ports: str = "", timing: str = "T3 (normal)",
             skip_ping: bool = False, extra_scripts: bool = False, timeout: int = 900,
             on_line: Callable[[str], None] | None = None) -> dict:
        args, warnings = self.build_args(target, profile, ports, timing, skip_ping, extra_scripts)
        fd, xml_path = tempfile.mkstemp(prefix="minisoc_nmap_", suffix=".xml")
        os.close(fd)
        full_args = args[:-2] + ["-oX", xml_path] + args[-2:]
        self.cancel_event.clear()
        for w in warnings:
            if on_line:
                on_line(f"[!] {w}")
        try:
            res = self.tools.run("nmap", full_args, timeout=timeout, on_line=on_line,
                                 cancel_event=self.cancel_event, on_stderr_line=on_line)
            xml_text = ""
            try:
                with open(xml_path, "r", encoding="utf-8", errors="replace") as fh:
                    xml_text = fh.read()
            except OSError:
                pass
        finally:
            try:
                os.unlink(xml_path)
            except OSError:
                pass
        parsed = parse_nmap_xml(xml_text) if xml_text.strip() else {"hosts": [], "stats": {}}
        return {"command": res.command_str, "returncode": res.returncode, "stdout": res.stdout,
                "stderr": res.stderr, "timed_out": res.timed_out, "cancelled": res.cancelled,
                "error": res.error, "warnings": warnings, **parsed}

    def cancel(self) -> None:
        self.cancel_event.set()


def parse_nmap_xml(xml_text: str) -> dict:
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        # Nmap was interrupted - try to close the document
        try:
            root = ET.fromstring(xml_text + "</nmaprun>")
        except ET.ParseError:
            return {"hosts": [], "stats": {}, "parse_error": "Could not parse Nmap XML"}
    hosts = []
    for h in root.findall("host"):
        status = h.find("status")
        addr_v4 = addr_v6 = mac = vendor = ""
        for a in h.findall("address"):
            t = a.get("addrtype")
            if t == "ipv4":
                addr_v4 = a.get("addr", "")
            elif t == "ipv6":
                addr_v6 = a.get("addr", "")
            elif t == "mac":
                mac, vendor = a.get("addr", ""), a.get("vendor", "")
        hostnames = [hn.get("name", "") for hn in h.findall("hostnames/hostname")]
        ports = []
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            scripts = [f"{s.get('id')}: {s.get('output', '').strip()[:300]}" for s in p.findall("script")]
            ports.append({
                "port": int(p.get("portid", 0)), "protocol": p.get("protocol", ""),
                "state": st.get("state", "") if st is not None else "",
                "reason": st.get("reason", "") if st is not None else "",
                "service": svc.get("name", "") if svc is not None else "",
                "product": svc.get("product", "") if svc is not None else "",
                "version": " ".join(x for x in ((svc.get("version", "") if svc is not None else ""),
                                               (svc.get("extrainfo", "") if svc is not None else "")) if x),
                "scripts": scripts,
            })
        os_matches = [{"name": m.get("name", ""), "accuracy": m.get("accuracy", "")}
                      for m in h.findall("os/osmatch")][:3]
        hosts.append({"address": addr_v4 or addr_v6, "mac": mac, "vendor": vendor, "hostnames": hostnames,
                      "state": status.get("state", "") if status is not None else "",
                      "ports": ports, "os": os_matches})
    rs = root.find("runstats/hosts")
    fin = root.find("runstats/finished")
    stats = {"up": rs.get("up") if rs is not None else "", "down": rs.get("down") if rs is not None else "",
             "total": rs.get("total") if rs is not None else "",
             "elapsed": fin.get("elapsed") if fin is not None else "",
             "summary": fin.get("summary") if fin is not None else ""}
    return {"hosts": hosts, "stats": stats, "args": root.get("args", "")}


def classify_port(port: dict) -> tuple[str, str]:
    """Severity + explanation for an open port."""
    sev, why = RISKY_SERVICE_PORTS.get(port["port"], ("Info", "Open port"))
    return sev, why
