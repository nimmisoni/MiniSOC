"""
Rule-based log analysis.

Supported formats (auto-detected per line):
  * Linux syslog / auth.log / secure (sshd, sudo, su, PAM, useradd, UFW, fail2ban)
  * Apache / Nginx access logs (combined & common format)
  * Windows Security events exported as text/CSV (4625, 4624, 4720, 4732, 1102)
  * Generic application logs (ERROR / CRITICAL / FATAL / panic keywords)

Correlation rules:
  * Brute force: N failed logins from one IP within a time window
  * Web directory brute force: N HTTP 404s from one IP within 60s
"""
from __future__ import annotations

import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass

IP = r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{3,39})"


@dataclass
class LogFinding:
    rule: str
    severity: str
    message: str
    src_ip: str = ""
    username: str = ""
    line_number: int | None = None
    file_path: str = ""
    is_failed_login: bool = False


# (rule name, severity, compiled regex, failed_login flag)
LINE_RULES: list[tuple[str, str, re.Pattern, bool]] = [
    ("SSH Failed Password", "Low",
     re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from " + IP), True),
    ("SSH Invalid User", "Low", re.compile(r"Invalid user (?P<user>\S+) from " + IP), True),
    ("Authentication Failure", "Low",
     re.compile(r"authentication failure;.*?rhost=(?P<ip>[\d.a-fA-F:]+)?.*?(?:user=(?P<user>\S+))?"), True),
    ("SSH Root Login", "High", re.compile(r"Accepted \w+ for root from " + IP), False),
    ("SSH Login Success", "Info", re.compile(r"Accepted \w+ for (?P<user>\S+) from " + IP), False),
    ("Sudo Auth Failure", "Medium",
     re.compile(r"sudo:.*?(?:authentication failure|incorrect password attempts?).*?(?:user=(?P<user>\S+))?"),
     True),
    ("Sudo Not In Sudoers", "High", re.compile(r"sudo:\s+(?P<user>\S+) : user NOT in sudoers"), False),
    ("Su Failure", "Medium", re.compile(r"su(?:\[\d+\])?: (?:FAILED su|pam_unix\(su:auth\): authentication failure)"),
     True),
    ("New User Created", "Medium", re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,\s]+)"), False),
    ("User Added To Group", "Medium",
     re.compile(r"usermod\[\d+\]: add '(?P<user>[^']+)' to (?:shadow )?group '(?:sudo|wheel|admin)'"), False),
    ("Firewall Block", "Low", re.compile(r"\[UFW BLOCK\].*?SRC=(?P<ip>[\d.a-fA-F:]+)"), False),
    ("Fail2ban Ban", "Medium", re.compile(r"fail2ban.*?Ban (?P<ip>[\d.a-fA-F:]+)"), False),
    ("Possible Break-in Attempt", "Medium",
     re.compile(r"POSSIBLE BREAK-IN ATTEMPT.*?\[(?P<ip>[\d.]+)\]"), True),
    ("Windows Failed Logon (4625)", "Low",
     re.compile(r"(?:EventID[=:\s]*4625|\b4625\b.*An account failed to log on)"
                r"(?:.*?Account Name:\s*(?P<user>\S+))?(?:.*?Source Network Address:\s*" + IP + ")?", re.I | re.S),
     True),
    ("Windows Account Created (4720)", "Medium",
     re.compile(r"(?:EventID[=:\s]*4720|\b4720\b.*user account was created)", re.I), False),
    ("Windows Admin Group Change (4732)", "High",
     re.compile(r"(?:EventID[=:\s]*4732|\b4732\b.*member was added to a security-enabled local group)", re.I),
     False),
    ("Windows Audit Log Cleared (1102)", "Critical",
     re.compile(r"(?:EventID[=:\s]*1102|\b1102\b.*audit log was cleared)", re.I), False),
]

ACCESS_LOG_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?')

WEB_ATTACKS: list[tuple[str, str, re.Pattern]] = [
    ("SQL Injection Attempt", "High",
     re.compile(r"(union(\s|%20|\+|/\*\*/)+select|'(\s|%20|\+)*or(\s|%20|\+)*'?1'?(\s|%20|\+)*=(\s|%20|\+)*'?1|"
                r"information_schema|sleep\(\d+\)|benchmark\(|%27(%20|\+)*or|select.+from|xp_cmdshell)", re.I)),
    ("Cross-Site Scripting Attempt", "Medium",
     re.compile(r"(<script|%3cscript|javascript:|onerror\s*=|onload\s*=|%3csvg|alert\()", re.I)),
    ("Path Traversal Attempt", "High", re.compile(r"(\.\./|\.\.%2f|%2e%2e%2f|%2e%2e/|\.\.\\)", re.I)),
    ("Command Injection Attempt", "High",
     re.compile(r"(;|%3b|\|)\s*(wget|curl|nc|bash|sh|cat|id|whoami)(\s|%20|\+|$)|\$\(|%24%28", re.I)),
    ("Sensitive File Access", "High",
     re.compile(r"(/etc/passwd|/etc/shadow|win\.ini|/\.env\b|/\.git/|wp-config\.php|/proc/self)", re.I)),
    ("Web Shell Access", "Critical", re.compile(r"(c99|r57|shell|cmd)\.php(\?|$)", re.I)),
]

SCANNER_UA = re.compile(r"(nikto|sqlmap|nmap|gobuster|dirbuster|wpscan|nuclei|masscan|zgrab|acunetix|nessus|"
                        r"openvas|w3af|hydra|feroxbuster|ffuf)", re.I)

GENERIC_RULES: list[tuple[str, str, re.Pattern]] = [
    ("Critical Error", "High", re.compile(r"\b(CRITICAL|FATAL|EMERG|ALERT|panic|kernel panic)\b")),
    ("Segfault", "Medium", re.compile(r"segfault at", re.I)),
    ("Error", "Low", re.compile(r"\b(ERROR|ERR)\b")),
]


class LogAnalyzer:
    def __init__(self, bruteforce_threshold: int = 5, bruteforce_window: int = 300, http_404_threshold: int = 20):
        self.bf_threshold = bruteforce_threshold
        self.bf_window = bruteforce_window
        self.http404_threshold = http_404_threshold
        self.failed: dict[str, deque] = defaultdict(deque)
        self.notfound: dict[str, deque] = defaultdict(deque)
        self._bf_fired: dict[str, tuple[float, str]] = {}
        self._404_fired: dict[str, float] = {}

    def analyze_line(self, line: str, file_path: str = "", line_number: int | None = None,
                     now: float | None = None) -> list[LogFinding]:
        line = line.rstrip("\r\n")
        if not line.strip():
            return []
        now = now or time.time()
        out: list[LogFinding] = []

        m = ACCESS_LOG_RE.match(line)
        if m:
            out.extend(self._analyze_access(m, line, now))
        else:
            matched = False
            for rule, sev, rx, failed in LINE_RULES:
                mm = rx.search(line)
                if not mm:
                    continue
                gd = mm.groupdict()
                f = LogFinding(rule, sev, line.strip()[:500], gd.get("ip") or "", gd.get("user") or "",
                               is_failed_login=failed)
                out.append(f)
                matched = True
                if failed:
                    bf = self._track_failed(f.src_ip or f.username or "local", now)
                    if bf:
                        out.append(bf)
                break
            if not matched:
                for rule, sev, rx in GENERIC_RULES:
                    if rx.search(line):
                        out.append(LogFinding(rule, sev, line.strip()[:500]))
                        break
        for f in out:
            f.file_path = file_path
            f.line_number = line_number
        return out

    def _analyze_access(self, m: re.Match, line: str, now: float) -> list[LogFinding]:
        out: list[LogFinding] = []
        ip = m.group("ip")
        path = m.group("path")
        status = int(m.group("status"))
        ua = m.group("ua") or ""
        user = m.group("user") if m.group("user") not in ("-", None) else ""
        for rule, sev, rx in WEB_ATTACKS:
            if rx.search(path):
                out.append(LogFinding(rule, sev, f"{m.group('method')} {path[:300]} -> {status}", ip, user))
                break
        if SCANNER_UA.search(ua):
            out.append(LogFinding("Security Scanner Detected", "Medium",
                                  f"Scanner user-agent '{ua[:80]}' requested {path[:150]}", ip, user))
        if status in (401, 403) and re.search(r"(login|admin|wp-login|signin|auth)", path, re.I):
            f = LogFinding("Web Login Failure", "Low", f"{m.group('method')} {path[:200]} -> {status}", ip, user,
                           is_failed_login=True)
            out.append(f)
            bf = self._track_failed(ip, now)
            if bf:
                out.append(bf)
        if status == 404:
            dq = self.notfound[ip]
            dq.append(now)
            while dq and now - dq[0] > 60:
                dq.popleft()
            if len(dq) >= self.http404_threshold and now - self._404_fired.get(ip, 0) > 300:
                self._404_fired[ip] = now
                out.append(LogFinding("Web Directory Brute Force", "Medium",
                                      f"{len(dq)} HTTP 404 responses for {ip} within 60s (content discovery)", ip))
        if status >= 500:
            out.append(LogFinding("Server Error", "Low", f"{m.group('method')} {path[:200]} -> {status}", ip, user))
        return out

    def _track_failed(self, key: str, now: float) -> LogFinding | None:
        dq = self.failed[key]
        dq.append(now)
        while dq and now - dq[0] > self.bf_window:
            dq.popleft()
        if len(dq) >= self.bf_threshold:
            last, level = self._bf_fired.get(key, (0.0, ""))
            sev = "Critical" if len(dq) >= self.bf_threshold * 4 else "High"
            if now - last > self.bf_window or (sev == "Critical" and level != "Critical"):
                self._bf_fired[key] = (now, sev)
                ip = key if re.match(r"^[\d.:a-fA-F]+$", key) and any(c.isdigit() for c in key) else ""
                return LogFinding("Brute Force Attack", sev,
                                  f"{len(dq)} failed login attempts from {key} within {self.bf_window}s", ip,
                                  is_failed_login=False)
        return None

    def analyze_file(self, path: str, max_lines: int = 500_000) -> list[LogFinding]:
        findings: list[LogFinding] = []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh, start=1):
                if i > max_lines:
                    break
                findings.extend(self.analyze_line(line, path, i))
        return findings
