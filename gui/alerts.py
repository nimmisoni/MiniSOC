"""Alerts & Incidents page - alert management panel (incidents panel lives in gui/incidents.py)."""
from __future__ import annotations

from tkinter import messagebox

from core.config import ALERT_STATUSES, SEVERITIES
from core.event_manager import ALERTS_CHANGED, INCIDENTS_CHANGED
from gui.common import (COLORS, DataTable, FormDialog, PageBase, StatCard, TextView, button, entry, label, option,
                        tabview)
from gui.compat import ctk
from gui.incidents import IncidentsPanel


class AlertsPanel(ctk.CTkFrame):
    def __init__(self, master, page):
        super().__init__(master, fg_color="transparent")
        self.page = page
        self.c = page.c
        stats = ctk.CTkFrame(self, fg_color="transparent")
        stats.pack(fill="x")
        self.cards = {}
        for i, (k, col) in enumerate([("New", "#06b6d4"), ("Critical", "#ef4444"), ("High", "#f97316"),
                                      ("Medium", "#eab308"), ("Low", "#3b82f6"), ("Total", "#94a3b8")]):
            card = StatCard(stats, k if k != "New" else "New (unreviewed)", "0", col)
            card.grid(row=0, column=i, sticky="nsew", padx=3, pady=3)
            stats.grid_columnconfigure(i, weight=1)
            self.cards[k] = card
        fb = ctk.CTkFrame(self, fg_color="transparent")
        fb.pack(fill="x", pady=4)
        label(fb, "Severity", 11, "bold").pack(side="left")
        self.sev = option(fb, ["All", *SEVERITIES], width=110, command=lambda _v: self.refresh())
        self.sev.pack(side="left", padx=4)
        label(fb, "Status", 11, "bold").pack(side="left", padx=(8, 0))
        self.status = option(fb, ["All", *ALERT_STATUSES], width=130, command=lambda _v: self.refresh())
        self.status.pack(side="left", padx=4)
        self.search = entry(fb, "Search description / IP / category...", width=260)
        self.search.pack(side="left", padx=6)
        self.search.bind("<KeyRelease>", lambda _e: self.refresh())
        button(fb, "Acknowledge", lambda: self.set_status("Acknowledged"), "secondary", 110).pack(side="left", padx=3)
        button(fb, "Close", lambda: self.set_status("Closed"), "secondary", 80).pack(side="left", padx=3)
        button(fb, "Reopen", lambda: self.set_status("New"), "secondary", 80).pack(side="left", padx=3)
        button(fb, "↑ Escalate to incident", self.escalate, "primary", 170).pack(side="left", padx=3)
        button(fb, "Delete", self.delete, "danger", 80).pack(side="left", padx=3)
        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=1)
        body.grid_rowconfigure(0, weight=1)
        self.table = DataTable(body, [("id", "ID", 50), ("timestamp", "First seen", 135), ("last_seen", "Last seen", 135),
                                      ("severity", "Severity", 70), ("category", "Category", 150),
                                      ("source_module", "Module", 120), ("src_ip", "Source IP", 115),
                                      ("count", "Count", 50), ("status", "Status", 95), ("incident", "Incident", 70),
                                      ("description", "Description", 420)], height=16, on_select=self._detail)
        self.table.grid(row=0, column=0, sticky="nsew")
        self.detail = TextView(body, height=300)
        self.detail.grid(row=0, column=1, sticky="nsew", padx=(6, 0))

    def refresh(self):
        db = self.c.db
        rows = db.list_alerts(self.sev.get(), self.status.get(), self.search.get().strip(), limit=3000)
        for r in rows:
            r["incident"] = f"INC-{r['incident_id']:04d}" if r["incident_id"] else ""
        self.table.set_rows(rows)
        counts = {r["severity"]: r["c"] for r in db.query("SELECT severity, COUNT(*) c FROM alerts GROUP BY severity")}
        for k in ("Critical", "High", "Medium", "Low"):
            self.cards[k].set(counts.get(k, 0))
        self.cards["Total"].set(sum(counts.values()))
        self.cards["New"].set(db.count_new_alerts())

    def _ids(self) -> list[int]:
        sel = self.table.selected()
        if not sel:
            messagebox.showinfo("Alerts", "Select one or more alerts first.", parent=self)
        return [r["id"] for r in sel]

    def set_status(self, status: str):
        ids = self._ids()
        if ids:
            self.c.db.set_alert_status(ids, status)
            self.c.events.publish(ALERTS_CHANGED, None)
            self.refresh()

    def delete(self):
        ids = self._ids()
        if ids and messagebox.askyesno("Delete", f"Permanently delete {len(ids)} alert(s)? This cannot be undone.",
                                       parent=self):
            self.c.db.delete_alerts(ids)
            self.c.events.publish(ALERTS_CHANGED, None)
            self.refresh()

    def escalate(self):
        sel = self.table.selected()
        if not sel:
            messagebox.showinfo("Escalate", "Select one or more alerts first.", parent=self)
            return
        top = max(sel, key=lambda r: SEVERITIES[::-1].index(r["severity"]) if r["severity"] in SEVERITIES else 0)
        dlg = FormDialog(self, "Create incident from alerts", [
            ("title", "Title", "entry", f"{top['category']} - {top['src_ip'] or 'multiple sources'}"),
            ("severity", "Severity", "option", top["severity"] if top["severity"] != "Info" else "Low",
             ["Critical", "High", "Medium", "Low"]),
            ("description", "Description", "text", "\n".join(f"- {r['description']}" for r in sel[:20])),
        ], "Create incident")
        if not dlg.result or not dlg.result["title"]:
            return
        inc = self.c.alerts.escalate_alerts([r["id"] for r in sel], dlg.result["title"], dlg.result["severity"],
                                            dlg.result["description"], self.c.analyst)
        self.page.toast(f"Incident INC-{inc:04d} created from {len(sel)} alert(s)", "ok")
        self.refresh()
        self.page.incidents.refresh()
        self.page.tabs.set("Incidents")
        self.page.incidents.select(inc)

    def _detail(self, sel):
        if not sel:
            return
        a = sel[0]
        seg = [(f"Alert #{a['id']}\n", "h"), (f"{a['description']}\n\n", None)]
        for k in ("severity", "category", "source_module", "src_ip", "dst_ip", "timestamp", "last_seen", "count",
                  "status", "incident"):
            seg += [(f"{k.replace('_', ' ').title():<14}", "muted"), (f"{a.get(k) or '-'}\n", None)]
        self.detail.set_segments(seg)


class AlertsIncidentsPage(PageBase):
    title = "Alerts & Incidents"
    subtitle = "Triage alerts, manage incident lifecycle and analyst notes"
    refresh_ms = 5000

    def build(self):
        self.tabs = tabview(self.body)
        self.tabs.pack(fill="both", expand=True)
        self.alerts = AlertsPanel(self.tabs.add("Alerts"), self)
        self.alerts.pack(fill="both", expand=True)
        self.incidents = IncidentsPanel(self.tabs.add("Incidents"), self)
        self.incidents.pack(fill="both", expand=True)
        self.c.events.subscribe(INCIDENTS_CHANGED, lambda _p: self.visible and self.incidents.refresh())

    def refresh(self):
        self.alerts.refresh()
        self.incidents.refresh()
