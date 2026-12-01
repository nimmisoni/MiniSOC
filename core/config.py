"""
Central configuration and constants for MiniSOC.

Every other module imports paths and shared constants from here so that the
project can be moved to any folder and still run with a single command.
"""
from __future__ import annotations

import os
from datetime import datetime
from pathlib import Path

APP_NAME = "MiniSOC"
APP_FULL_NAME = "MiniSOC - Mini Security Operations Center"
APP_VERSION = "1.0.0"

BASE_DIR = Path(__file__).resolve().parent.parent
DATABASE_DIR = BASE_DIR / "database"
DB_PATH = Path(os.environ.get("MINISOC_DB", DATABASE_DIR / "minisoc.db"))
REPORTS_DIR = BASE_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
CAPTURES_DIR = BASE_DIR / "captures"
ASSETS_DIR = BASE_DIR / "assets"
SAMPLE_LOGS_DIR = ASSETS_DIR / "sample_logs"
WORDLIST_PATH = ASSETS_DIR / "wordlists" / "common.txt"
SAMPLE_PCAP_PATH = ASSETS_DIR / "sample_traffic.pcap"
TOOLS_DIR = BASE_DIR / "tools"          # Windows tool builds installed by core/tool_installer.py

# Severity model used everywhere (alerts, findings, log events, IOC risk)
SEVERITIES = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0, "Unknown": 0}

ALERT_STATUSES = ["New", "Acknowledged", "Closed"]
INCIDENT_STATUSES = ["Open", "Investigating", "Resolved"]

# Ports that are commonly abused or should not be exposed. Used by the
# traffic analyzer and the Nmap result classifier.
SUSPICIOUS_PORTS = {
    4444: "Metasploit default reverse shell",
    1337: "Common backdoor / leet port",
    31337: "Back Orifice backdoor",
    12345: "NetBus trojan",
    6667: "IRC (often used for botnet C2)",
    6666: "IRC / trojans",
    5555: "Android ADB / trojans",
    9001: "Tor ORPort",
    2323: "Alternate Telnet (Mirai botnet)",
}

RISKY_SERVICE_PORTS = {
    21: ("Medium", "FTP transmits credentials in cleartext"),
    23: ("High", "Telnet transmits credentials in cleartext"),
    25: ("Low", "SMTP exposed - check for open relay"),
    69: ("Medium", "TFTP has no authentication"),
    111: ("Medium", "RPCbind exposed"),
    135: ("Medium", "MS RPC exposed"),
    139: ("Medium", "NetBIOS exposed"),
    445: ("High", "SMB exposed - frequent ransomware entry point"),
    1433: ("Medium", "MSSQL database exposed"),
    1521: ("Medium", "Oracle database exposed"),
    2049: ("Medium", "NFS exposed"),
    3306: ("Medium", "MySQL database exposed"),
    3389: ("High", "RDP exposed - brute force target"),
    5432: ("Medium", "PostgreSQL database exposed"),
    5900: ("High", "VNC exposed"),
    6379: ("High", "Redis exposed (often unauthenticated)"),
    9200: ("High", "Elasticsearch exposed (often unauthenticated)"),
    11211: ("Medium", "Memcached exposed"),
    27017: ("High", "MongoDB exposed (often unauthenticated)"),
}
for _p, _d in SUSPICIOUS_PORTS.items():
    RISKY_SERVICE_PORTS.setdefault(_p, ("High", f"Suspicious port: {_d}"))

DEFAULT_SETTINGS = {
    "notify_whatsapp": "0",
    "notify_provider": "callmebot",
    "notify_phone": "",
    "notify_callmebot_key": "",
    "notify_twilio_sid": "",
    "notify_twilio_token": "",
    "notify_twilio_from": "whatsapp:+14155238886",
    "notify_twilio_content_sid": "",
    "notify_twilio_own_template": "",
    "notify_telegram_token": "",
    "notify_telegram_chat_id": "",
    "analyst_name": "SOC Analyst",
    "appearance_mode": "dark",
    "dashboard_refresh_seconds": "5",
    "auto_incident_high": "1",
    "event_retention_days": "90",
    # detection thresholds
    "bruteforce_threshold": "5",
    "bruteforce_window_seconds": "300",
    "portscan_threshold": "20",
    "portscan_window_seconds": "60",
    "synflood_threshold": "200",
    "icmpflood_threshold": "100",
    "dns_query_length_threshold": "50",
    "http_404_threshold": "20",
    "exfil_bytes_threshold": "52428800",
    # tool execution
    "nmap_timeout": "900",
    "nikto_timeout": "1200",
    "gobuster_timeout": "900",
    "whatweb_timeout": "180",
    "nuclei_timeout": "1800",
    "harvester_timeout": "600",
    "tshark_max_duration": "3600",
    "gobuster_wordlist": str(WORDLIST_PATH),
    "gobuster_threads": "10",
    "harvester_sources": "crtsh,hackertarget,rapiddns",
    # threat intelligence (empty = not configured)
    "api_virustotal": "",
    "api_abuseipdb": "",
    "api_otx": "",
    "api_abusech": "",
    "geoip_db_path": "",
    # authorized scope (one per line; empty = confirmation dialog only)
    "authorized_scope": "",
    "default_interface": "",
    "wsl_distro": "kali-linux",
    "use_wsl_tools": "0",        # 1 = also look for Linux tools inside WSL (optional)
}


def ensure_dirs() -> None:
    """Create all runtime folders if they do not exist."""
    for d in (DATABASE_DIR, DB_PATH.parent, REPORTS_DIR, LOGS_DIR, CAPTURES_DIR, ASSETS_DIR):
        d.mkdir(parents=True, exist_ok=True)


def now_str() -> str:
    """Local timestamp in the single format used across the database."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def severity_rank(sev: str | None) -> int:
    return SEVERITY_RANK.get((sev or "").capitalize(), 0)
