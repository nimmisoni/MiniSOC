"""Nikto web server scanner integration."""
from __future__ import annotations

import re
import threading
from typing import Callable
from urllib.parse import urlparse

from core.tool_manager import ToolManager
from core.validators import validate_url_target

INFO_PREFIXES = ("Target IP", "Target Hostname", "Target Port", "Start Time", "End Time", "host(s) tested",
                 "requests:", "Server:", "SSL Info", "Ciphers", "Issuer", "Subject", "Root page", "Scan terminated",
                 "No CGI Directories", "Platform", "Nikto v", "Message:", "Target Host")

HIGH_KW = re.compile(r"(remote code|command execution|rce|sql injection|shellshock|backdoor|default (password|"
                     r"credentials)|arbitrary file|directory traversal|webshell|admin login|phpmyadmin|"
                     r"/etc/passwd|config.*(readable|found)|database file|\.git|\.env|\.sql)", re.I)
MED_KW = re.compile(r"(xss|cross.site|outdated|vulnerab|osvdb|cve-|directory indexing|listing|http trace|"
                    r"put method|delete method|webdav|backup|test page|login|default file|information disclosure|"
                    r"admin)", re.I)
LOW_KW = re.compile(r"(header|x-frame-options|x-content-type|strict-transport|clickjacking|cookie|"
                    r"httponly|secure flag|banner|etag|inode|allowed http methods|server leaks)", re.I)


def severity_for(text: str) -> str:
    if HIGH_KW.search(text):
        return "High"
    if MED_KW.search(text):
        return "Medium"
    if LOW_KW.search(text):
        return "Low"
    return "Info"


def parse_nikto_output(stdout: str) -> list[dict]:
    findings = []
    seen = set()
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line.startswith("+ "):
            continue
        text = line[2:].strip()
        if any(text.startswith(p) for p in INFO_PREFIXES) or not text:
            continue
        if text in seen:
            continue
        seen.add(text)
        ref = ""
        m = re.search(r"(CVE-\d{4}-\d+|OSVDB-\d+)", text)
        if m:
            ref = m.group(1)
        mref = re.search(r"See: (\S+)", text)
        if mref:
            ref = (ref + " " + mref.group(1)).strip()
        path = ""
        mp = re.match(r"(?:[A-Z]+ )?(/\S*): ", text)
        if mp:
            path = mp.group(1)
        title = text.split(": ", 1)[-1] if mp else text
        findings.append({"title": title[:200], "severity": severity_for(text), "description": text,
                         "evidence": path, "reference": ref})
    return findings


class NiktoScanner:
    def __init__(self, tools: ToolManager):
        self.tools = tools
        self.cancel_event = threading.Event()

    def scan(self, url: str, timeout: int = 1200, tuning: str = "", on_line: Callable[[str], None] | None = None):
        url = validate_url_target(url)
        p = urlparse(url)
        port = str(p.port or (443 if p.scheme == "https" else 80))
        args = ["-h", p.hostname or "", "-p", port, "-ask", "no", "-nointeractive",
                "-maxtime", f"{max(60, timeout - 30)}s"]
        if p.scheme == "https":
            args.append("-ssl")
        if p.path and p.path != "/":
            args += ["-root", p.path.rstrip("/")]
        if tuning and re.fullmatch(r"[0-9a-cx]{1,14}", tuning):
            args += ["-Tuning", tuning]
        self.cancel_event.clear()
        res = self.tools.run("nikto", args, timeout=timeout, on_line=on_line, cancel_event=self.cancel_event,
                             on_stderr_line=on_line)
        if res.returncode not in (0, 1) and "Unknown option" in (res.stdout + res.stderr):
            # older Nikto without -nointeractive/-maxtime
            args = [a for a in args if a not in ("-nointeractive",)]
            if "-maxtime" in args:
                i = args.index("-maxtime")
                del args[i:i + 2]
            res = self.tools.run("nikto", args, timeout=timeout, on_line=on_line, cancel_event=self.cancel_event)
        return {"command": res.command_str, "returncode": res.returncode, "raw": res.stdout + "\n" + res.stderr,
                "findings": parse_nikto_output(res.stdout), "error": res.error, "cancelled": res.cancelled,
                "timed_out": res.timed_out}

    def cancel(self):
        self.cancel_event.set()
