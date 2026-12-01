"""ProjectDiscovery Nuclei template-based scanner integration."""
from __future__ import annotations

import json
import re
import threading
from typing import Callable

from core.tool_manager import ToolManager
from core.validators import ValidationError, validate_url_target

SEV_MAP = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info",
           "unknown": "Info"}
ALLOWED_SEVERITIES = {"critical", "high", "medium", "low", "info"}


def parse_nuclei_jsonl(text: str) -> list[dict]:
    findings = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except json.JSONDecodeError:
            continue
        info = d.get("info", {}) or {}
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        cls = info.get("classification") or {}
        cves = cls.get("cve-id") or []
        if isinstance(cves, str):
            cves = [cves]
        extracted = d.get("extracted-results") or []
        findings.append({
            "title": info.get("name") or d.get("template-id", "Nuclei finding"),
            "severity": SEV_MAP.get(str(info.get("severity", "info")).lower(), "Info"),
            "description": (info.get("description") or "").strip()[:1500]
                           + f"\nTemplate: {d.get('template-id', '')} ({d.get('type', '')})",
            "evidence": (d.get("matched-at") or d.get("host") or "")
                        + (f" | extracted: {', '.join(map(str, extracted))[:300]}" if extracted else ""),
            "reference": ", ".join([*map(str, cves), *map(str, refs[:3])])[:900],
        })
    return findings


class NucleiScanner:
    def __init__(self, tools: ToolManager):
        self.tools = tools
        self.cancel_event = threading.Event()

    def scan(self, url: str, severities: str = "low,medium,high,critical", tags: str = "", rate_limit: int = 50,
             timeout: int = 1800, on_line: Callable[[str], None] | None = None):
        url = validate_url_target(url)
        sev = [s.strip().lower() for s in severities.split(",") if s.strip()]
        if not sev or not set(sev) <= ALLOWED_SEVERITIES:
            raise ValidationError("Severity filter must be a list of critical,high,medium,low,info")
        if tags and not re.fullmatch(r"[a-zA-Z0-9_-]+(,[a-zA-Z0-9_-]+)*", tags):
            raise ValidationError("Tags must look like cve,misconfig,exposure")
        rate_limit = max(1, min(int(rate_limit), 500))
        base = ["-u", url, "-severity", ",".join(sev), "-rate-limit", str(rate_limit), "-silent", "-nc"]
        if tags:
            base += ["-tags", tags]
        self.cancel_event.clear()
        collected: list[str] = []

        def cb(line: str):
            collected.append(line)
            if on_line:
                on_line(_pretty(line))

        res = None
        for json_flag in (["-jsonl", "-duc"], ["-jsonl"], ["-json"]):
            collected.clear()
            res = self.tools.run("nuclei", base + json_flag, timeout=timeout, on_line=cb,
                                 cancel_event=self.cancel_event, on_stderr_line=on_line)
            if "flag provided but not defined" not in res.stderr:
                break
        assert res is not None
        return {"command": res.command_str, "returncode": res.returncode,
                "raw": res.stdout + "\n" + res.stderr, "findings": parse_nuclei_jsonl("\n".join(collected)),
                "error": res.error, "cancelled": res.cancelled, "timed_out": res.timed_out}

    def cancel(self):
        self.cancel_event.set()


def _pretty(line: str) -> str:
    try:
        d = json.loads(line)
        info = d.get("info", {})
        return f"[{info.get('severity', '?')}] {info.get('name', d.get('template-id'))} -> {d.get('matched-at', '')}"
    except (json.JSONDecodeError, AttributeError):
        return line
