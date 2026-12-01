"""WhatWeb web technology fingerprinting integration."""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from typing import Callable

from core.tool_manager import ToolManager
from core.validators import validate_url_target

INTERESTING = {
    "WordPress": ("Low", "CMS detected - keep core and plugins updated"),
    "Joomla": ("Low", "CMS detected - keep core and extensions updated"),
    "Drupal": ("Low", "CMS detected - keep core and modules updated"),
    "phpMyAdmin": ("Medium", "Database admin interface exposed"),
    "X-Powered-By": ("Low", "Technology disclosure through X-Powered-By header"),
    "PasswordField": ("Info", "Login form present"),
    "Apache": ("Info", "Web server"),
    "nginx": ("Info", "Web server"),
    "Microsoft-IIS": ("Info", "Web server"),
    "PHP": ("Info", "Server-side language"),
    "HTTPServer": ("Info", "Server banner"),
}


def parse_whatweb_json(text: str) -> list[dict]:
    """WhatWeb --log-json produces a JSON array (older versions: one object per line)."""
    text = text.strip()
    entries = []
    if not text:
        return entries
    try:
        data = json.loads(text)
        entries = data if isinstance(data, list) else [data]
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip().rstrip(",")
            if line in ("[", "]", ""):
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return [e for e in entries if isinstance(e, dict)]


def entries_to_tech(entries: list[dict]) -> list[dict]:
    tech = []
    for e in entries:
        target = e.get("target", "")
        status = e.get("http_status", "")
        for name, data in (e.get("plugins") or {}).items():
            vals = []
            if isinstance(data, dict):
                for key in ("version", "string", "os", "module", "account"):
                    v = data.get(key)
                    if v:
                        vals.extend(v if isinstance(v, list) else [v])
            tech.append({"target": target, "status": status, "plugin": name,
                         "version": ", ".join(str(v) for v in data.get("version", []) if v)
                         if isinstance(data, dict) and isinstance(data.get("version"), list) else "",
                         "details": ", ".join(str(v) for v in vals)[:300]})
    return tech


def parse_whatweb_text(stdout: str) -> list[dict]:
    """Fallback parser for the console format: http://x [200 OK] Apache[2.4], PHP[7.4]"""
    tech = []
    for line in stdout.splitlines():
        m = re.match(r"^(\S+) \[(\d{3})[^\]]*\] (.*)$", line.strip())
        if not m:
            continue
        for part in re.split(r",\s(?=[A-Za-z])", m.group(3)):
            mm = re.match(r"([^\[]+)(?:\[(.*)\])?", part.strip())
            if mm:
                tech.append({"target": m.group(1), "status": m.group(2), "plugin": mm.group(1).strip(),
                             "version": "", "details": (mm.group(2) or "")[:300]})
    return tech


def tech_to_findings(tech: list[dict]) -> list[dict]:
    findings = []
    seen = set()
    for t in tech:
        key = (t["plugin"], t["details"])
        if key in seen:
            continue
        seen.add(key)
        sev, note = INTERESTING.get(t["plugin"], ("Info", "Technology fingerprint"))
        detail = t["details"] or t["version"]
        if t["version"] and sev == "Info":
            sev, note = "Low", "Version disclosed - verify it is patched"
        findings.append({"title": f"{t['plugin']}" + (f" {detail}" if detail else ""), "severity": sev,
                         "description": f"{note}. Detected on {t['target']} (HTTP {t['status']}).",
                         "evidence": detail, "reference": ""})
    return findings


class WhatWebScanner:
    def __init__(self, tools: ToolManager):
        self.tools = tools
        self.cancel_event = threading.Event()

    def scan(self, url: str, aggression: int = 1, timeout: int = 180, on_line: Callable[[str], None] | None = None):
        url = validate_url_target(url)
        aggression = 3 if int(aggression) >= 3 else 1
        fd, json_path = tempfile.mkstemp(prefix="minisoc_whatweb_", suffix=".json")
        os.close(fd)
        args = ["--color=never", "--no-errors", "-a", str(aggression), f"--log-json={json_path}", url]
        self.cancel_event.clear()
        try:
            res = self.tools.run("whatweb", args, timeout=timeout, on_line=on_line, cancel_event=self.cancel_event,
                                 on_stderr_line=on_line)
            try:
                with open(json_path, "r", encoding="utf-8", errors="replace") as fh:
                    json_text = fh.read()
            except OSError:
                json_text = ""
        finally:
            try:
                os.unlink(json_path)
            except OSError:
                pass
        tech = entries_to_tech(parse_whatweb_json(json_text)) or parse_whatweb_text(res.stdout)
        return {"command": res.command_str, "returncode": res.returncode, "raw": res.stdout + "\n" + res.stderr,
                "technologies": tech, "findings": tech_to_findings(tech), "error": res.error,
                "cancelled": res.cancelled, "timed_out": res.timed_out}

    def cancel(self):
        self.cancel_event.set()
