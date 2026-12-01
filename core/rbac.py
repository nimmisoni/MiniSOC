"""Role-based access control (RBAC) for MiniSOC.

Three roles, each a superset of the one below it:

  viewer   - read-only: dashboards, alerts, incidents, scan results, reports (open/download/export)
  analyst  - viewer + run scans/captures/IOC/OSINT, manage monitored logs, triage alerts,
             work incidents (create, update, notes) and generate reports
  admin    - analyst + delete data, settings, API keys, notifications, tools, database and user management

Every API endpoint is mapped to exactly one permission below. An endpoint that is missing from the map is
treated as admin-only when it changes something, so a new endpoint can never be open by accident.
"""
from __future__ import annotations

ROLES = {
    "admin": "Administrator",
    "analyst": "SOC Analyst",
    "viewer": "Viewer (read-only)",
}
ROLE_ORDER = ["viewer", "analyst", "admin"]

PERMISSIONS = {
    "view": "See dashboards, alerts, incidents, scan results and reports",
    "scan": "Run scans, packet captures, IOC lookups and OSINT",
    "logs": "Add, remove and analyze monitored log files",
    "respond": "Acknowledge/close alerts, escalate, create and update incidents, add notes",
    "report": "Generate PDF reports",
    "delete": "Delete scans, alerts, incidents, reports and stored events",
    "admin": "Settings, API keys, notifications, tools, database and user accounts",
}

ROLE_PERMISSIONS = {
    "viewer": {"view"},
    "analyst": {"view", "scan", "logs", "respond", "report"},
    "admin": set(PERMISSIONS),
}

# endpoint (Flask view function name) -> permission
ENDPOINT_PERMISSION = {
    # read-only
    "dashboard": "view", "alerts": "view", "incidents": "view", "incident": "view", "scans": "view",
    "scan_detail": "view", "findings": "view", "captures": "view", "capture_download": "view",
    "ioc_history": "view", "ioc_detail": "view", "ioc_sources": "view", "logs_state": "view",
    "logs_events": "view", "net_info": "view", "net_status": "view", "net_conns": "view", "nmap_opts": "view",
    "nmap_classify": "view", "tshark_info": "view", "tshark_status": "view", "webscan_opts": "view",
    "osint_status": "view", "report_list": "view", "report_file": "view", "export": "view", "job_status": "view",
    "tools_get": "view", "feeds_status": "view", "settings_get": "view", "change_pw": "view",
    # active work
    "net_start": "scan", "net_stop": "scan", "nmap_scan": "scan", "tshark_start": "scan", "tshark_stop": "scan",
    "pcap_analyze": "scan", "pcap_upload": "scan", "ioc_analyze": "scan", "webscan": "scan", "osint": "scan",
    "job_cancel": "scan",
    "logs_add": "logs", "logs_path_action": "logs", "logs_system": "logs", "logs_analyze": "logs",
    "alerts_status": "respond", "alerts_escalate": "respond", "incident_create": "respond",
    "incident_update": "respond", "incident_note": "respond",
    "report_create": "report",
    # destructive
    "scan_delete": "delete", "alerts_delete": "delete", "incident_delete": "delete", "report_delete": "delete",
    "logs_clear": "delete",
    # administration
    "settings_save": "admin", "notify_test": "admin", "tools_install": "admin", "tools_recheck": "admin",
    "feeds_update": "admin", "database_action": "admin", "users_list": "admin", "users_create": "admin",
    "users_update": "admin", "users_delete": "admin",
}


def normalize_role(role: str | None) -> str:
    role = (role or "").strip().lower()
    return role if role in ROLES else "viewer"


def permissions_for(role: str | None) -> set[str]:
    return set(ROLE_PERMISSIONS[normalize_role(role)])


def required_permission(endpoint: str | None, method: str) -> str:
    if endpoint in ENDPOINT_PERMISSION:
        return ENDPOINT_PERMISSION[endpoint]
    return "view" if method in ("GET", "HEAD") else "admin"


def allowed(role: str | None, endpoint: str | None, method: str) -> bool:
    return required_permission(endpoint, method) in permissions_for(role)
