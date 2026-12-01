"""Incident management panel (used inside the Alerts & Incidents page)."""
from __future__ import annotations

from tkinter import messagebox

from core.config import INCIDENT_STATUSES, SEVERITIES
from core.event_manager import INCIDENTS_CHANGED
from gui.common import (COLORS, DataTable, FormDialog, TextView, button, entry, font, label, option, panel)
from gui.compat import ctk


class IncidentsPanel(ctk.CTkFrame):
    def __init__(self, master, page):
        super().__init__(master, fg_color="transparent")
        self.page = page
        self.c = page.c
        self.current: dict | None = None
        fb = ctk.CTkFrame(self, fg_color="transparent")
        fb.pack(fill="x", pady=4)
        label(fb, "Status", 11, "bold").pack(side="left")
        self.f_status = option(fb, ["All", *INCIDENT_STATUSES], width=130, command=lambda _v: self.refresh())
        self.f_status.pack(side="left", padx=4)
        label(fb, "Severity", 11, "bold").pack(side="left", padx=(8, 0))
        self.f_sev = option(fb, ["All", *SEVERITIES[:4]], width=110, command=lambda _v: self.refresh())
        self.f_sev.pack(side="left", padx=4)
        self.search = entry(fb, "Search incidents...", width=240)
        self.search.pack(side="left", padx=6)
        self.search.bind("<KeyRelease>", lambda _e: self.refresh())
        button(fb, "+ New incident", self.new_incident, "primary", 130).pack(side="left", padx=4)
        button(fb, "Delete", self.delete, "danger", 80).pack(side="left", padx=4)
        self.count_lbl = label(fb, "", 11, color=COLORS["muted"])
        self.count_lbl.pack(side="left", padx=8)

        body = ctk.CTkFrame(self, fg_color="transparent")
        body.pack(fill="both", expand=True)
        body.grid_columnconfigure(0, weight=3)
        body.grid_columnconfigure(1, weight=2)
        body.grid_rowconfigure(0, weight=1)
        self.table = DataTable(body, [("ref", "ID", 75), ("severity", "Severity", 70), ("status", "Status", 95),
                                      ("title", "Title", 300), ("assigned_to", "Assigned", 90),
                                      ("alert_count", "Alerts", 55), ("note_count", "Notes", 50),
                                      ("created_at", "Created", 135), ("updated_at", "Updated", 135)], height=16,
                               selectmode="browse", on_select=self._on_select)
        self.table.grid(row=0, column=0, sticky="nsew")

        d = panel(body)
        d.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        self.d_title = ctk.CTkLabel(d, text="Select an incident", font=font(15, "bold"), text_color=COLORS["text"],
                                    anchor="w", justify="left", wraplength=480)
        self.d_title.pack(fill="x", padx=10, pady=(10, 4))
        row = ctk.CTkFrame(d, fg_color="transparent")
        row.pack(fill="x", padx=10, pady=2)
        label(row, "Status", 11, "bold").pack(side="left")
        self.d_status = option(row, INCIDENT_STATUSES, width=130)
        self.d_status.pack(side="left", padx=4)
        label(row, "Severity", 11, "bold").pack(side="left", padx=(6, 0))
        self.d_sev = option(row, SEVERITIES[:4], width=100)
        self.d_sev.pack(side="left", padx=4)
        row2 = ctk.CTkFrame(d, fg_color="transparent")
        row2.pack(fill="x", padx=10, pady=2)
        label(row2, "Assigned to", 11, "bold").pack(side="left")
        self.d_assign = entry(row2, "analyst name", width=160)
        self.d_assign.pack(side="left", padx=4)
        button(row2, "Save changes", self.save, "success", 120).pack(side="left", padx=6)
        self.d_info = TextView(d, height=150)
        self.d_info.pack(fill="both", expand=True, padx=10, pady=4)
        label(d, "Analyst notes / timeline", 12, "bold").pack(anchor="w", padx=10)
        self.notes = TextView(d, height=150)
        self.notes.pack(fill="both", expand=True, padx=10, pady=4)
        nb = ctk.CTkFrame(d, fg_color="transparent")
        nb.pack(fill="x", padx=10, pady=(0, 10))
        self.note_entry = entry(nb, "Add an investigation note...", width=360)
        self.note_entry.pack(side="left", fill="x", expand=True)
        self.note_entry.bind("<Return>", lambda _e: self.add_note())
        button(nb, "Add note", self.add_note, "primary", 90).pack(side="left", padx=4)

    def refresh(self):
        rows = self.c.db.list_incidents(self.f_status.get(), self.f_sev.get(), self.search.get().strip())
        for r in rows:
            r["ref"] = f"INC-{r['id']:04d}"
        self.table.set_rows(rows)
        open_n = sum(1 for r in rows if r["status"] != "Resolved")
        self.count_lbl.configure(text=f"{len(rows)} incident(s), {open_n} open")
        if self.current:
            fresh = self.c.db.get_incident(self.current["id"])
            if fresh is None:
                self.current = None
            elif fresh["updated_at"] != self.current.get("updated_at"):
                self.show(fresh)

    def select(self, incident_id: int):
        inc = self.c.db.get_incident(incident_id)
        if inc:
            self.show(inc)

    def _on_select(self, sel):
        if sel:
            inc = self.c.db.get_incident(sel[0]["id"])
            if inc:
                self.show(inc)

    def show(self, inc: dict):
        self.current = inc
        self.d_title.configure(text=f"INC-{inc['id']:04d}  {inc['title']}")
        self.d_status.set(inc["status"])
        self.d_sev.set(inc["severity"] if inc["severity"] in SEVERITIES[:4] else "Low")
        self.d_assign.delete(0, "end")
        if inc.get("assigned_to"):
            self.d_assign.insert(0, inc["assigned_to"])
        alerts = self.c.db.alerts_for_incident(inc["id"])
        seg = [("Created  ", "muted"), (f"{inc['created_at']}\n", None), ("Updated  ", "muted"),
               (f"{inc['updated_at']}\n", None)]
        if inc.get("resolved_at"):
            seg += [("Resolved ", "muted"), (f"{inc['resolved_at']}\n", "good")]
        if inc.get("src_ip"):
            seg += [("Source   ", "muted"), (f"{inc['src_ip']}\n", None)]
        seg += [("\nDescription\n", "h"), (f"{inc.get('description') or '-'}\n", None),
                (f"\nLinked alerts ({len(alerts)})\n", "h")]
        for a in alerts[:30]:
            seg.append((f"  #{a['id']} [{a['severity']}] x{a['count']} {a['description'][:150]}\n", None))
        self.d_info.set_segments(seg)
        notes = self.c.db.list_incident_notes(inc["id"])
        nseg = []
        for n in notes:
            nseg += [(f"{n['timestamp']}  {n['author']}\n", "h"), (f"  {n['note']}\n\n", None)]
        self.notes.set_segments(nseg or [("No notes yet.", "muted")])

    def save(self):
        if not self.current:
            return
        self.c.db.update_incident(self.current["id"], status=self.d_status.get(), severity=self.d_sev.get(),
                                  assigned_to=self.d_assign.get().strip())
        if self.d_status.get() != self.current["status"]:
            self.c.db.add_incident_note(self.current["id"], self.c.analyst,
                                        f"Status changed {self.current['status']} -> {self.d_status.get()}")
            if self.d_status.get() == "Resolved":
                ids = [a["id"] for a in self.c.db.alerts_for_incident(self.current["id"])]
                self.c.db.set_alert_status(ids, "Closed")
        self.c.events.publish(INCIDENTS_CHANGED, self.current["id"])
        self.page.toast(f"INC-{self.current['id']:04d} updated", "ok")
        self.select(self.current["id"])
        self.refresh()

    def add_note(self):
        text = self.note_entry.get().strip()
        if not self.current or not text:
            return
        self.c.db.add_incident_note(self.current["id"], self.c.analyst, text)
        self.note_entry.delete(0, "end")
        self.select(self.current["id"])
        self.refresh()

    def new_incident(self):
        dlg = FormDialog(self, "New incident", [
            ("title", "Title", "entry", ""),
            ("severity", "Severity", "option", "Medium", ["Critical", "High", "Medium", "Low"]),
            ("assigned_to", "Assigned to", "entry", self.c.analyst),
            ("src_ip", "Source IP / host", "entry", ""),
            ("description", "Description", "text", ""),
        ], "Create")
        if not dlg.result or not dlg.result["title"]:
            return
        r = dlg.result
        inc = self.c.db.create_incident(r["title"], r["severity"], r["description"], r["assigned_to"], "Manual",
                                        r["src_ip"])
        self.c.db.add_incident_note(inc, self.c.analyst, "Incident created manually.")
        self.refresh()
        self.select(inc)

    def delete(self):
        if not self.current:
            return
        if messagebox.askyesno("Delete incident", f"Permanently delete INC-{self.current['id']:04d} and its notes?"
                               " This cannot be undone.", parent=self):
            self.c.db.delete_incident(self.current["id"])
            self.current = None
            self.d_title.configure(text="Select an incident")
            self.d_info.set_text("")
            self.notes.set_text("")
            self.refresh()
