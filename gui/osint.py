"""OSINT & Information Gathering page (theHarvester, WHOIS, DNS, crt.sh, WhatWeb)."""
from __future__ import annotations

import json

from core.validators import ValidationError, validate_domain
from gui.common import (COLORS, Console, DataTable, PageBase, StatusDot, TextView, button, checkbox,
                        confirm_authorization, entry, label, tabview)
from gui.compat import ctk


class OSINTPage(PageBase):
    title = "OSINT & Information Gathering"
    subtitle = "Domain, DNS, WHOIS, email & subdomain intelligence"

    def build(self):
        self.running = False
        top = ctk.CTkFrame(self.body, fg_color=COLORS["panel"], corner_radius=10)
        top.pack(fill="x", pady=(0, 6))
        r1 = ctk.CTkFrame(top, fg_color="transparent")
        r1.pack(fill="x", padx=10, pady=(10, 4))
        label(r1, "Domain", 12, "bold").pack(side="left", padx=(2, 4))
        self.domain = entry(r1, "example.com", width=300)
        self.domain.pack(side="left", padx=4)
        self.domain.bind("<Return>", lambda _e: self.start())
        self.btn = button(r1, "▶ Gather Intelligence", self.start, "success", 170)
        self.btn.pack(side="left", padx=(12, 4))
        self.btn_cancel = button(r1, "■ Cancel", self.cancel, "danger", 90, state="disabled")
        self.btn_cancel.pack(side="left", padx=4)
        self.progress = ctk.CTkProgressBar(r1, mode="indeterminate", width=140, progress_color=COLORS["accent"])
        self.progress.pack(side="left", padx=10)
        self.progress.set(0)
        self.status = StatusDot(r1, "Idle", "#64748b")
        self.status.pack(side="left", padx=6)
        r2 = ctk.CTkFrame(top, fg_color="transparent")
        r2.pack(fill="x", padx=10, pady=(4, 10))
        self.cb_whois = checkbox(r2, "WHOIS", True)
        self.cb_dns = checkbox(r2, "DNS records", True)
        self.cb_crt = checkbox(r2, "Subdomains (crt.sh CT logs)", True)
        self.cb_harv = checkbox(r2, "theHarvester (emails/hosts)", True)
        self.cb_ww = checkbox(r2, "WhatWeb technology (active)", False)
        for cb in (self.cb_whois, self.cb_dns, self.cb_crt, self.cb_harv, self.cb_ww):
            cb.pack(side="left", padx=8)
        label(r2, "Harvester sources", 11, "bold").pack(side="left", padx=(16, 4))
        self.sources = entry(r2, "crtsh,hackertarget", width=220)
        self.sources.insert(0, self.c.db.get_setting("harvester_sources", "crtsh"))
        self.sources.pack(side="left")
        self.tool_lbl = label(self.body, "", 11, color=COLORS["muted"], anchor="w")
        self.tool_lbl.pack(fill="x")

        tabs = tabview(self.body)
        tabs.pack(fill="both", expand=True, pady=(4, 0))
        self.tabs = tabs
        names = ["Summary", "WHOIS", "DNS Records", "Emails", "Hosts & Subdomains", "Technology", "Console",
                 "History"]
        t = {n: tabs.add(n) for n in names}
        self.summary = TextView(t["Summary"], height=380)
        self.summary.pack(fill="both", expand=True)
        self.whois_view = TextView(t["WHOIS"], height=380, mono_font=True)
        self.whois_view.pack(fill="both", expand=True)
        self.t_dns = DataTable(t["DNS Records"], [("type", "Type", 80), ("value", "Value", 700)], height=14,
                               severity_key=None)
        self.t_dns.pack(fill="both", expand=True)
        self.t_email = DataTable(t["Emails"], [("email", "Email address", 360), ("source", "Source", 160)], height=14,
                                 severity_key=None)
        self.t_email.pack(fill="both", expand=True)
        self.t_hosts = DataTable(t["Hosts & Subdomains"], [("host", "Host / subdomain", 360), ("ip", "IP", 160),
                                                           ("source", "Source", 160)], height=14, severity_key=None)
        self.t_hosts.pack(fill="both", expand=True)
        self.t_tech = DataTable(t["Technology"], [("plugin", "Technology", 180), ("details", "Version / details", 360),
                                                  ("target", "Target", 240), ("status", "HTTP", 60)], height=14,
                                severity_key=None)
        self.t_tech.pack(fill="both", expand=True)
        self.console = Console(t["Console"], height=380)
        self.console.pack(fill="both", expand=True)
        hb = ctk.CTkFrame(t["History"], fg_color="transparent")
        hb.pack(fill="x")
        button(hb, "↻ Refresh", self.refresh, "secondary", 100).pack(side="left", pady=4)
        self.t_hist = DataTable(t["History"], [("id", "ID", 50), ("started_at", "Date", 140), ("target", "Domain", 200),
                                               ("status", "Status", 90), ("summary", "Summary", 480)], height=14,
                                severity_key=None, status_key="status", on_double=self._load)
        self.t_hist.pack(fill="both", expand=True)

    def refresh(self):
        st = self.c.tools.status()
        parts = []
        for name in ("theHarvester", "whatweb", "whois", "dig"):
            info = st.get(name)
            if info is not None:
                parts.append(f"{name}: {'OK' if info.available else 'missing'}")
        from integrations.whois_dns import HAVE_DNSPYTHON, HAVE_PYWHOIS
        parts.append(f"dnspython: {'OK' if HAVE_DNSPYTHON else 'missing'}")
        parts.append(f"python-whois: {'OK' if HAVE_PYWHOIS else 'missing (RDAP/CLI fallback)'}")
        self.tool_lbl.configure(text="Tool status - " + " | ".join(parts) +
                                "   (Passive sources only, except WhatWeb which contacts the target)")
        self.t_hist.set_rows(self.c.db.list_scans(tools=["osint"]))

    def start(self):
        if self.running:
            return
        try:
            domain = validate_domain(self.domain.get())
        except ValidationError as exc:
            self.error("Invalid domain", exc)
            return
        if self.cb_ww.get() and not confirm_authorization(self, self.c, domain, "WhatWeb (active fingerprinting)"):
            return
        self.running = True
        self.btn.configure(state="disabled")
        self.btn_cancel.configure(state="normal")
        self.progress.start()
        self.console.clear()
        self.tabs.set("Console")
        self.status.set(f"Gathering intelligence on {domain} ...", COLORS["accent"])
        self.c.run_task(self.c.scans.run_osint, domain, bool(self.cb_whois.get()), bool(self.cb_dns.get()),
                        bool(self.cb_harv.get()), bool(self.cb_crt.get()), bool(self.cb_ww.get()),
                        self.sources.get().strip(), self.console.write, on_done=self._done, on_error=self._failed)

    def cancel(self):
        self.c.scans.harvester.cancel()
        self.c.scans.whatweb.cancel()
        self.status.set("Cancelling ...", "#facc15")

    def _finish(self):
        self.running = False
        self.btn.configure(state="normal")
        self.btn_cancel.configure(state="disabled")
        self.progress.stop()
        self.progress.set(0)

    def _failed(self, exc):
        self._finish()
        self.status.set("Error", "#ef4444")
        self.console.write(f"[!] {exc}")
        self.error("OSINT failed", exc)

    def _done(self, out: dict):
        self._finish()
        self.status.set(f"Done: {out.get('summary', '')}", "#22c55e")
        self.show(out)
        self.refresh()
        self.tabs.set("Summary")

    def show(self, out: dict):
        w = out.get("whois") or {}
        dns = out.get("dns") or {}
        recs = dns.get("records", {})
        seg = [(f"OSINT report for {out.get('domain')}\n", "h"), (f"{out.get('summary', '')}\n\n", "muted")]
        seg += [("Registration\n", "h")]
        for k in ("registrar", "org", "country", "creation_date", "expiration_date"):
            if w.get(k):
                seg.append((f"  {k.replace('_', ' ').title():<18}{w[k]}\n", None))
        if w.get("error"):
            seg.append((f"  WHOIS unavailable: {w['error']}\n", "warn"))
        if not w:
            seg.append(("  (not requested)\n", "muted"))
        seg.append(("\nInfrastructure\n", "h"))
        for rt in ("A", "AAAA", "MX", "NS"):
            if recs.get(rt):
                seg.append((f"  {rt:<6}{', '.join(recs[rt])[:300]}\n", None))
        spf = [t for t in recs.get("TXT", []) if t.lower().startswith("v=spf1")]
        dmarc_hint = "present" if any("dmarc" in t.lower() for t in recs.get("TXT", [])) else "check _dmarc record"
        if recs:
            seg.append((f"  SPF   {'present: ' + spf[0][:120] if spf else 'NOT FOUND (email spoofing risk)'}\n",
                        None if spf else "warn"))
            seg.append((f"  DMARC {dmarc_hint}\n", "muted"))
        hosts = sorted(set(out.get("hosts", [])) | set(out.get("subdomains", [])))
        seg += [("\nPublic exposure\n", "h"), (f"  Emails discovered      {len(out.get('emails', []))}\n", None),
                (f"  Hosts / subdomains     {len(hosts)}\n", None), (f"  IP addresses           "
                                                                    f"{len(out.get('ips', []))}\n", None),
                (f"  Technologies           {len(out.get('technologies', []))}\n", None)]
        if out.get("errors"):
            seg.append(("\nUnavailable / errors\n", "h"))
            for e in out["errors"]:
                seg.append((f"  - {e}\n", "warn"))
        self.summary.set_segments(seg)
        raw = w.get("raw") or json.dumps({k: v for k, v in w.items() if k != "raw"}, indent=2, default=str)
        self.whois_view.set_text(raw or "No WHOIS data")
        self.t_dns.set_rows([{"type": rt, "value": v} for rt, vals in recs.items() for v in vals])
        self.t_email.set_rows([{"email": e, "source": "theHarvester"} for e in out.get("emails", [])])
        hrows = []
        sub = set(out.get("subdomains", []))
        for h in hosts:
            name, _, ip = h.partition(":")
            hrows.append({"host": name, "ip": ip, "source": "crt.sh" if h in sub else "theHarvester"})
        self.t_hosts.set_rows(hrows)
        self.t_tech.set_rows(out.get("technologies", []))

    def _load(self, row):
        scan = self.c.db.get_scan(row["id"])
        if not scan:
            return
        try:
            out = json.loads(scan["result_json"] or "{}")
        except json.JSONDecodeError:
            out = {}
        out["summary"] = scan["summary"]
        self.show(out)
        self.tabs.set("Summary")
