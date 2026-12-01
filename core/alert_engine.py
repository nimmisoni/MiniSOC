"""
Centralised alert generation, de-duplication and incident escalation.

Every module (network monitor, log monitor, scanners, IOC analyzer) raises
alerts through AlertEngine.raise_alert so that behaviour is consistent:

* Same alert (same dedup key) inside the dedup window -> counter is increased
  instead of creating a new row (prevents alert storms).
* Critical alerts (and High alerts if enabled in Settings) automatically open
  an incident, or are attached to an existing open incident for the same
  category + source IP.
"""
from __future__ import annotations

import hashlib

from core.config import SEVERITIES
from core.database import Database, ago
from core.event_manager import ALERT_NEW, ALERTS_CHANGED, INCIDENTS_CHANGED, EventBus
from core.logger import get_logger

log = get_logger("alerts")


class AlertEngine:
    def __init__(self, db: Database, events: EventBus):
        self.db = db
        self.events = events

    @staticmethod
    def make_dedup_key(category: str, src_ip: str, dst_ip: str, description: str) -> str:
        raw = f"{category}|{src_ip}|{dst_ip}|{description[:120]}"
        return hashlib.sha1(raw.encode("utf-8", "ignore")).hexdigest()

    def raise_alert(self, severity: str, category: str, description: str, source_module: str,
                    src_ip: str = "", dst_ip: str = "", related_table: str = "", related_id=None,
                    dedup_window_seconds: int = 600, dedup_key: str | None = None) -> int:
        severity = severity.capitalize() if severity else "Low"
        if severity not in SEVERITIES:
            severity = "Low"
        key = dedup_key or self.make_dedup_key(category, src_ip or "", dst_ip or "", description)
        try:
            existing = self.db.find_alert_by_dedup(key, ago(seconds=dedup_window_seconds))
            if existing:
                self.db.bump_alert(existing["id"])
                self.events.publish(ALERTS_CHANGED, existing["id"])
                return existing["id"]

            incident_id = self._maybe_escalate(severity, category, description, src_ip or "")
            alert_id = self.db.insert_alert(severity, category, description, source_module, src_ip or "",
                                            dst_ip or "", key, related_table, related_id, incident_id)
        except Exception:  # noqa: BLE001
            log.exception("Failed to store alert: %s", description)
            return -1
        log.info("ALERT [%s] %s: %s (src=%s)", severity, category, description, src_ip)
        alert = {"id": alert_id, "severity": severity, "category": category, "description": description,
                 "src_ip": src_ip, "incident_id": incident_id}
        self.events.publish(ALERT_NEW, alert)
        self.events.publish(ALERTS_CHANGED, alert_id)
        return alert_id

    def _maybe_escalate(self, severity: str, category: str, description: str, src_ip: str):
        auto_high = self.db.get_setting("auto_incident_high", "1") == "1"
        if severity != "Critical" and not (severity == "High" and auto_high):
            return None
        existing = self.db.find_open_incident(category, src_ip, ago(hours=24))
        if existing:
            if SEVERITIES.index(severity) < SEVERITIES.index(existing["severity"]):
                self.db.update_incident(existing["id"], severity=severity)
            self.events.publish(INCIDENTS_CHANGED, existing["id"])
            return existing["id"]
        title = f"{category}" + (f" from {src_ip}" if src_ip else "")
        inc_id = self.db.create_incident(title=title, severity=severity, description=description,
                                         category=category, src_ip=src_ip)
        self.db.add_incident_note(inc_id, "MiniSOC", f"Incident auto-created from {severity} alert: {description}")
        self.events.publish(INCIDENTS_CHANGED, inc_id)
        return inc_id

    def escalate_alerts(self, alert_ids: list[int], title: str, severity: str, description: str,
                        analyst: str) -> int:
        """Manual escalation from the Alerts page."""
        alerts = [a for a in (self.db.get_alert(i) for i in alert_ids) if a]
        src = alerts[0]["src_ip"] if alerts else ""
        cat = alerts[0]["category"] if alerts else "Manual"
        inc_id = self.db.create_incident(title, severity, description, assigned_to=analyst, category=cat,
                                         src_ip=src or "")
        self.db.link_alerts_to_incident(alert_ids, inc_id)
        self.db.add_incident_note(inc_id, analyst, f"Incident created from {len(alert_ids)} alert(s).")
        self.events.publish(INCIDENTS_CHANGED, inc_id)
        self.events.publish(ALERTS_CHANGED, None)
        return inc_id
