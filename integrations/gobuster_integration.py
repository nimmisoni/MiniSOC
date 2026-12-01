"""Gobuster directory / file enumeration integration."""
from __future__ import annotations

import os
import re
import threading
from typing import Callable

from core.tool_manager import ToolManager
from core.validators import ValidationError, validate_url_target

LINE_RE = re.compile(r"^(?P<path>\S+)\s+\(Status:\s*(?P<status>\d{3})\)(?:\s*\[Size:\s*(?P<size>\d+)\])?"
                     r"(?:\s*\[-->\s*(?P<redirect>[^\]]+)\])?")
# Gobuster 2.x style:  /admin (Status: 301)  or  "Found: /admin (Status: 200)"
LINE_RE_OLD = re.compile(r"^(?:Found:\s*)?(?P<path>/\S*)\s+\(Status:\s*(?P<status>\d{3})\)")

SENSITIVE = [
    (re.compile(r"(\.git|\.svn|\.hg|\.env|\.htpasswd|\.DS_Store|web\.config|wp-config|config\.php|\.bak|\.sql|"
                r"backup|dump|\.zip|\.tar|id_rsa)", re.I), "High"),
    (re.compile(r"(admin|phpmyadmin|manager|console|dashboard|cpanel|webdav|server-status|actuator|debug|"
                r"phpinfo|install|setup|test)", re.I), "Medium"),
    (re.compile(r"(login|upload|api|cgi-bin|private|logs?|tmp|old)", re.I), "Low"),
]


def classify_path(path: str, status: int) -> str:
    for rx, sev in SENSITIVE:
        if rx.search(path):
            if status in (401, 403) and sev == "High":
                return "Medium"
            return sev if status < 400 or status in (401, 403) else "Info"
    return "Info"


def parse_gobuster_output(stdout: str, base_url: str) -> list[dict]:
    findings = []
    for raw in stdout.splitlines():
        line = raw.strip()
        m = LINE_RE.match(line) or LINE_RE_OLD.match(line)
        if not m:
            continue
        path = m.group("path")
        if not path.startswith("/"):
            path = "/" + path
        status = int(m.group("status"))
        gd = m.groupdict()
        size = gd.get("size") or ""
        redirect = gd.get("redirect") or ""
        sev = classify_path(path, status)
        findings.append({
            "title": f"Discovered {path} (HTTP {status})", "severity": sev,
            "description": f"Path {base_url.rstrip('/')}{path} responded with HTTP {status}"
                           + (f", size {size}" if size else "") + (f", redirects to {redirect}" if redirect else ""),
            "evidence": f"{base_url.rstrip('/')}{path}", "reference": "", "status": status,
        })
    return findings


class GobusterScanner:
    def __init__(self, tools: ToolManager):
        self.tools = tools
        self.cancel_event = threading.Event()

    def scan(self, url: str, wordlist: str, threads: int = 10, extensions: str = "", timeout: int = 900,
             status_codes: str = "", on_line: Callable[[str], None] | None = None):
        url = validate_url_target(url)
        if not wordlist or not os.path.isfile(wordlist):
            raise ValidationError(f"Wordlist not found: {wordlist}")
        threads = max(1, min(int(threads), 50))
        args = ["dir", "-u", url, "-w", wordlist, "-t", str(threads), "-q", "-z", "-k", "--timeout", "10s"]
        if extensions:
            if not re.fullmatch(r"[a-zA-Z0-9]{1,8}(,[a-zA-Z0-9]{1,8}){0,9}", extensions):
                raise ValidationError("Extensions must look like php,txt,html")
            args += ["-x", extensions]
        if status_codes:
            if not re.fullmatch(r"\d{3}(,\d{3})*", status_codes):
                raise ValidationError("Status codes must look like 200,204,301")
            args += ["-s", status_codes, "-b", ""]
        self.cancel_event.clear()
        res = None
        for _attempt in range(6):
            res = self.tools.run("gobuster", args, timeout=timeout, on_line=on_line, cancel_event=self.cancel_event,
                                 on_stderr_line=on_line)
            err = res.stderr + "\n" + res.stdout[-2000:]
            m = re.search(r"flag provided but not defined:\s*-{1,2}([\w-]+)", err)
            if res.cancelled or res.timed_out or not m:
                break
            bad = m.group(1)
            if on_line:
                on_line(f"[*] This gobuster version does not support {'-' if len(bad) == 1 else '--'}{bad}; retrying without it")
            for form in (f"-{bad}", f"--{bad}"):
                while form in args:
                    i = args.index(form)
                    takes_value = form in ("--timeout", "-s", "-b", "-x", "-t")
                    del args[i:i + (2 if takes_value else 1)]
        if res is not None and res.returncode not in (0, None) and "Incorrect Usage" in res.stderr + res.stdout \
                and "-m" not in args:
            args = ["-m", "dir", "-u", url, "-w", wordlist, "-t", str(threads), "-q", "-k"]
            res = self.tools.run("gobuster", args, timeout=timeout, on_line=on_line, cancel_event=self.cancel_event)
        assert res is not None
        return {"command": res.command_str, "returncode": res.returncode, "raw": res.stdout + "\n" + res.stderr,
                "findings": parse_gobuster_output(res.stdout, url), "error": res.error,
                "cancelled": res.cancelled, "timed_out": res.timed_out}

    def cancel(self):
        self.cancel_event.set()
