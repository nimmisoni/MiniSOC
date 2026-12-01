"""Security Reports page (PDF generation, history, CSV export)."""
from __future__ import annotations

import os
from tkinter import messagebox

from core.config import REPORTS_DIR
from core.event_manager import REPORTS_CHANGED
from core.report_generator import PERIODS, SECTIONS, ReportGenerator
from gui.common import (COLORS, DataTable, PageBase, StatusDot, ask_save_file, button, checkbox, entry, label,
                        open_path, option, panel)
from gui.compat import ctk


class ReportsPage(PageBase):
    title = "Security Reports"
    subtitle = "Generate PDF reports and export data"

    def build(self):
        self.gen = ReportGenerator(self.c.db)
        self.busy = False
        top = ctk.CTkFrame(self.body, fg_color="transparent")
        top.pack(fill="x")
        top.grid_columnconfigure(0, weight=3)
        top.grid_columnconfigure(1, weight=2)
        p = panel(top)
        p.grid(row=0, column=0, sticky="nsew", padx=(0, 4))
        label(p, "New PDF report", 14, "bold").pack(anchor="w", padx=12, pady=(10, 4))
        r = ctk.CTkFrame(p, fg_color="transparent")
        r.pack(fill="x", padx=12, pady=4)
        label(r, "Title", 12, "bold").pack(side="left")
        self.title_e = entry(r, "Report title", width=320)
        self.title_e.insert(0, "MiniSOC Security Assessment Report")
        self.title_e.pack(side="left", padx=6)
        label(r, "Period", 12, "bold").pack(side="left", padx=(10, 0))
        self.period = option(r, list(PERIODS), width=150)
        self.period.set("Last 7 days")
        self.period.pack(side="left", padx=6)
        grid = ctk.CTkFrame(p, fg_color="transparent")
        grid.pack(fill="x", padx=12, pady=4)
        self.sections = {}
        for i, s in enumerate(SECTIONS):
            cb = checkbox(grid, s, True)
            cb.grid(row=i // 3, column=i % 3, sticky="w", padx=6, pady=3)
            self.sections[s] = cb
        rb = ctk.CTkFrame(p, fg_color="transparent")
        rb.pack(fill="x", padx=12, pady=(6, 12))
        self.btn = button(rb, "\u2399 Generate PDF", self.generate, "success", 150)
        self.btn.pack(side="left")
        self.status = StatusDot(rb, "Ready", "#64748b")
        self.status.pack(side="left", padx=12)

        e = panel(top)
        e.grid(row=0, column=1, sticky="nsew", padx=(4, 0))
        label(e, "Export data (CSV)", 14, "bold").pack(anchor="w", padx=12, pady=(10, 4))
        self.dataset = option(e, list(ReportGenerator.EXPORTS), width=240)
        self.dataset.pack(anchor="w", padx=12, pady=4)
        button(e, "Export CSV...", self.export_csv, "primary", 140).pack(anchor="w", padx=12, pady=4)
        label(e, f"Reports folder:\n{REPORTS_DIR}", 10, color=COLORS["muted"], anchor="w", justify="left").pack(
            anchor="w", padx=12, pady=(6, 2))
        button(e, "Open reports folder", lambda: open_path(str(REPORTS_DIR)), "secondary", 170).pack(
            anchor="w", padx=12, pady=(2, 12))

        hb = ctk.CTkFrame(self.body, fg_color="transparent")
        hb.pack(fill="x", pady=(10, 4))
        label(hb, "Previous reports", 14, "bold").pack(side="left")
        button(hb, "Delete", self.delete, "danger", 80).pack(side="right", padx=3)
        button(hb, "Open", self.open_selected, "primary", 80).pack(side="right", padx=3)
        button(hb, "↻ Refresh", self.refresh, "secondary", 100).pack(side="right", padx=3)
        self.table = DataTable(self.body, [("id", "ID", 45), ("created_at", "Created", 140), ("title", "Title", 280),
                                           ("period", "Period", 110), ("generated_by", "Analyst", 100),
                                           ("summary", "Summary", 320), ("file", "File", 260)], height=12,
                               severity_key=None, on_double=lambda r: open_path(r["file_path"]))
        self.table.pack(fill="both", expand=True)

    def refresh(self):
        rows = self.c.db.list_reports()
        for r in rows:
            r["file"] = os.path.basename(r["file_path"]) + ("" if os.path.exists(r["file_path"]) else "  (missing)")
        self.table.set_rows(rows)

    def generate(self):
        if self.busy:
            return
        sections = [s for s, cb in self.sections.items() if cb.get()]
        if not sections:
            self.error("Report", "Select at least one section.")
            return
        title = self.title_e.get().strip() or "MiniSOC Security Report"
        self.busy = True
        self.btn.configure(state="disabled")
        self.status.set("Generating report ...", COLORS["accent"])

        def done(res):
            path, summary = res
            self.busy = False
            self.btn.configure(state="normal")
            self.status.set(f"Saved {os.path.basename(path)}", "#22c55e")
            self.c.events.publish(REPORTS_CHANGED, path)
            self.refresh()
            if messagebox.askyesno("Report ready", f"Report generated:\n{path}\n\n{summary}\n\nOpen it now?",
                                   parent=self):
                open_path(path)

        def fail(exc):
            self.busy = False
            self.btn.configure(state="normal")
            self.status.set("Error", "#ef4444")
            self.error("Report generation failed", exc)

        self.c.run_task(self.gen.generate, title, self.period.get(), sections, self.c.analyst, self.c.user_id,
                        on_done=done, on_error=fail)

    def export_csv(self):
        ds = self.dataset.get()
        path = ask_save_file(self, "Export CSV", ".csv", (("CSV", "*.csv"),),
                             ds.lower().replace(" ", "_") + ".csv")
        if not path:
            return
        try:
            n = self.gen.export_csv(ds, path)
        except Exception as exc:  # noqa: BLE001
            self.error("Export failed", exc)
            return
        self.toast(f"Exported {n} rows to {path}", "ok")
        self.info("Export", f"Exported {n} rows to\n{path}")

    def _sel(self):
        sel = self.table.selected()
        if not sel:
            self.info("Reports", "Select a report first.")
        return sel

    def open_selected(self):
        for r in self._sel()[:1]:
            open_path(r["file_path"])

    def delete(self):
        sel = self._sel()
        if sel and messagebox.askyesno("Delete", f"Delete {len(sel)} report(s) and their PDF files? This cannot be "
                                                 "undone.", parent=self):
            for r in sel:
                self.c.db.delete_report(r["id"])
            self.refresh()
