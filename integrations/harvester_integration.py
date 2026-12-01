"""theHarvester OSINT integration (emails, hosts, IPs, URLs, ASNs)."""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import threading
import xml.etree.ElementTree as ET
from typing import Callable

from core.tool_manager import ToolManager
from core.validators import ValidationError, validate_domain

SOURCE_RE = re.compile(r"^[a-z0-9_-]+(,[a-z0-9_-]+)*$")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")


def _empty() -> dict:
    return {"emails": [], "hosts": [], "ips": [], "urls": [], "asns": []}


def parse_harvester_json(text: str) -> dict:
    out = _empty()
    try:
        d = json.loads(text)
    except json.JSONDecodeError:
        return out
    out["emails"] = sorted(set(d.get("emails", []) or []))
    out["hosts"] = sorted(set(d.get("hosts", []) or []))
    out["ips"] = sorted(set(d.get("ips", []) or []))
    out["urls"] = sorted(set(d.get("interesting_urls", []) or []))
    out["asns"] = sorted(set(d.get("asns", []) or []))
    return out


def parse_harvester_xml(text: str) -> dict:
    out = _empty()
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return out
    out["emails"] = sorted({e.text for e in root.iter("email") if e.text})
    hosts = set()
    for h in root.iter("host"):
        name = h.findtext("hostname") or h.text
        if name and name.strip():
            hosts.add(name.strip())
    out["hosts"] = sorted(hosts)
    out["ips"] = sorted({e.text for e in root.iter("ip") if e.text})
    return out


def parse_harvester_stdout(stdout: str, domain: str) -> dict:
    out = _empty()
    section = ""
    for raw in stdout.splitlines():
        line = raw.strip()
        low = line.lower()
        if low.startswith("[*]"):
            if "email" in low:
                section = "emails"
            elif "host" in low:
                section = "hosts"
            elif "ip" in low:
                section = "ips"
            elif "url" in low:
                section = "urls"
            elif "asn" in low:
                section = "asns"
            else:
                section = ""
            continue
        if not line or line.startswith("-") or not section:
            continue
        if section == "emails":
            out["emails"].extend(EMAIL_RE.findall(line))
        elif section == "hosts" and domain in low:
            out["hosts"].append(line.split(":")[0])
        else:
            out[section].append(line)
    for k in out:
        out[k] = sorted(set(out[k]))
    return out


class HarvesterScanner:
    def __init__(self, tools: ToolManager):
        self.tools = tools
        self.cancel_event = threading.Event()

    def run(self, domain: str, sources: str = "crtsh", limit: int = 200, timeout: int = 600,
            on_line: Callable[[str], None] | None = None) -> dict:
        domain = validate_domain(domain)
        sources = sources.replace(" ", "").lower() or "crtsh"
        if not SOURCE_RE.match(sources):
            raise ValidationError("Sources must be a comma separated list, e.g. crtsh,hackertarget")
        limit = max(10, min(int(limit), 1000))
        tmpdir = tempfile.mkdtemp(prefix="minisoc_harvester_")
        base = os.path.join(tmpdir, "result")
        args = ["-d", domain, "-b", sources, "-l", str(limit), "-f", base]
        self.cancel_event.clear()
        try:
            res = self.tools.run("theHarvester", args, timeout=timeout, on_line=on_line,
                                 cancel_event=self.cancel_event, on_stderr_line=on_line)
            data = _empty()
            for path, parser in ((base + ".json", parse_harvester_json), (base + ".xml", parse_harvester_xml),
                                 (base, parse_harvester_json)):
                if os.path.isfile(path):
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        parsed = parser(fh.read())
                    if any(parsed.values()):
                        data = parsed
                        break
            if not any(data.values()):
                data = parse_harvester_stdout(res.stdout, domain)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        return {"command": res.command_str, "returncode": res.returncode, "raw": res.stdout + "\n" + res.stderr,
                "error": res.error, "cancelled": res.cancelled, **data}

    def cancel(self):
        self.cancel_event.set()
