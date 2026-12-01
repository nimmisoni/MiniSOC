"""IOC Analyzer page."""
from __future__ import annotations

import json

from core.validators import detect_ioc_type, refang
from gui.common import (COLORS, SEVERITY_COLORS, DataTable, PageBase, StatusDot, TextView, button, checkbox, entry,
                        font, label, panel, tabview)
from gui.compat import ctk

STATUS_TEXT = {"malicious": "MALICIOUS", "suspicious": "Suspicious", "clean": "Clean / no detections",
               "not_found": "Not found in source", "not_configured": "Not configured", "error": "Error / unavailable",
               "not_applicable": "Info"}
STATUS_SEV = {"malicious": "Critical", "suspicious": "Medium", "clean": "Low", "not_found": "Info",
              "not_configured": "Unknown", "error": "Unknown", "not_applicable": "Info"}


class IOCPage(PageBase):
    title = "IOC Analyzer"
    subtitle = "Investigate IPs, domains, URLs and file hashes"

    def build(self):
        self.busy = False
        top = ctk.CTkFrame(self.body, fg_color=COLORS["panel"], corner_radius=10)
        top.pack(fill="x", pady=(0, 6))
        row = ctk.CTkFrame(top, fg_color="transparent")
        row.pack(fill="x", padx=10, pady=10)
        label(row, "Indicator", 12, "bold").pack(side="left", padx=(2, 4))
        self.ioc = entry(row, "IP, domain, URL, MD5/SHA1/SHA256 (defanged OK: hxxp://evil[.]com)", width=520)
        self.ioc.pack(side="left", padx=4)
        self.ioc.bind("<KeyRelease>", self._detect)
        self.ioc.bind("<Return>", lambda _e: self.analyze())
        self.type_lbl = label(row, "Type: -", 12, "bold", COLORS["muted"])
        self.type_lbl.pack(side="left", padx=8)
        self.whois = checkbox(row, "WHOIS", True)
        self.whois.pack(side="left", padx=6)
        self.btn = button(row, "\u2315 Analyze", self.analyze, "success", 110)
        self.btn.pack(side="left", padx=6)
        button(row, "Bulk analyze...", self.bulk, "secondary", 120).pack(side="left", padx=4)
        self.status = StatusDot(row, "Ready", "#64748b")
        self.status.pack(side="left", padx=8)
        self.src_lbl = label(self.body, "", 11, color=COLORS["muted"], anchor="w")
        self.src_lbl.pack(fill="x")

        main = ctk.CTkFrame(self.body, fg_color="transparent")
        main.pack(fill="both", expand=True, pady=(4, 0))
        main.grid_columnconfigure(0, weight=3)
        main.grid_columnconfigure(1, weight=2)
        main.grid_rowconfigure(1, weight=1)

        verdict = panel(main)
        verdict.grid(row=0, column=0, columnspan=2, sticky="ew", padx=2, pady=(0, 6))
        self.v_level = ctk.CTkLabel(verdict, text="--", font=font(26, "bold"), text_color=COLORS["muted"], width=170)
        self.v_level.pack(side="left", padx=16, pady=10)
        vtxt = ctk.CTkFrame(verdict, fg_color="transparent")
        vtxt.pack(side="left", fill="x", expand=True, pady=8)
        self.v_value = label(vtxt, "Submit an indicator to start the investigation", 14, "bold", anchor="w")
        self.v_value.pack(fill="x")
        self.v_verdict = label(vtxt, "", 12, color=COLORS["muted"], anchor="w", justify="left", wraplength=900)
        self.v_verdict.pack(fill="x")
        self.v_score = label(verdict, "", 20, "bold", COLORS["accent"])
        self.v_score.pack(side="right", padx=16)

        tabs = tabview(main)
        tabs.grid(row=1, column=0, sticky="nsew", padx=2)
        self.tabs = tabs
        t_det, t_src, t_raw = tabs.add("Investigation"), tabs.add("Threat Intelligence"), tabs.add("Raw WHOIS")
        self.details = TextView(t_det, height=380)
        self.details.pack(fill="both", expand=True)
        label(t_src, "Only external threat-intelligence sources can confirm an indicator as malicious. "
                     "'Not configured' means no API key is set - this is NOT a clean result.", 11,
              color=COLORS["muted"], anchor="w", justify="left", wraplength=700).pack(fill="x", pady=4)
        self.t_src = DataTable(t_src, [("source", "Source", 130), ("status_text", "Result", 150),
                                       ("score", "Score", 55), ("detail", "Details", 520)], height=10,
                               severity_key="sev", on_double=self._open_link)
        self.t_src.pack(fill="both", expand=True)
        self.raw = TextView(t_raw, height=380, mono_font=True)
        self.raw.pack(fill="both", expand=True)

        hist = panel(main)
        hist.grid(row=1, column=1, sticky="nsew", padx=(6, 2))
        hb = ctk.CTkFrame(hist, fg_color="transparent")
        hb.pack(fill="x", padx=8, pady=(8, 4))
        label(hb, "Investigation history", 13, "bold").pack(side="left")
        self.h_search = entry(hb, "Search...", width=150)
        self.h_search.pack(side="right")
        self.h_search.bind("<KeyRelease>", lambda _e: self.refresh())
        self.t_hist = DataTable(hist, [("timestamp", "Time", 125), ("ioc_value", "Indicator", 200),
                                       ("ioc_type", "Type", 55), ("risk_level", "Risk", 70)], height=14,
                                severity_key="risk_level", on_double=self._load_hist)
        self.t_hist.pack(fill="both", expand=True, padx=6, pady=(0, 6))

    def refresh(self):
        self.t_hist.set_rows(self.c.db.list_iocs(search=self.h_search.get().strip()))
        conf = self.c.ioc.intel.configured_sources()
        on = [k for k, v in conf.items() if v]
        self.src_lbl.configure(
            text=("Threat-intel sources configured: " + ", ".join(on)) if on else
            "⚠ No threat-intelligence API keys configured (Settings > API Keys). Results will be limited to "
            "DNS/WHOIS enrichment and unconfirmed heuristics.", text_color=COLORS["muted"] if on else "#facc15")

    def _detect(self, _e=None):
        t = detect_ioc_type(self.ioc.get())
        self.type_lbl.configure(text=f"Type: {t.upper() if t else 'invalid'}",
                                text_color=COLORS["accent"] if t else "#f87171")

    # ---------------------------------------------------------- analyze
    def analyze(self, value: str | None = None):
        if self.busy:
            return
        value = (value or self.ioc.get()).strip()
        if not detect_ioc_type(value):
            self.error("Invalid IOC", "Enter a valid IP address, domain, URL or MD5/SHA1/SHA256 hash.")
            return
        self.busy = True
        self.btn.configure(state="disabled")
        self.status.set(f"Investigating {refang(value)} ...", COLORS["accent"])
        self.c.run_task(self.c.ioc.analyze, value, True, bool(self.whois.get()), on_done=self._done,
                        on_error=self._failed)

    def _failed(self, exc):
        self.busy = False
        self.btn.configure(state="normal")
        self.status.set("Error", "#ef4444")
        self.error("IOC analysis failed", exc)

    def _done(self, r: dict):
        self.busy = False
        self.btn.configure(state="normal")
        self.status.set("Done", "#22c55e")
        self.show_result(r)
        self.refresh()
        if r.get("confirmed_malicious"):
            self.toast(f"Malicious IOC confirmed: {r['value']}", "error")

    def show_result(self, r: dict):
        level = r.get("risk_level", "Unknown")
        color = SEVERITY_COLORS.get(level, COLORS["muted"])
        self.v_level.configure(text=level.upper(), text_color=color)
        self.v_value.configure(text=f"{r.get('type', '?').upper()}  {r.get('value')}")
        self.v_verdict.configure(text=r.get("verdict", ""), text_color=color if r.get("confirmed_malicious")
                                 else COLORS["text"])
        self.v_score.configure(text=f"Risk score {r.get('risk_score', 0)}/100")
        en = r.get("enrichment", {})
        seg: list[tuple[str, str | None]] = []

        def h(t):
            seg.append((f"\n{t}\n", "h"))

        def kv(k, v):
            seg.append((f"  {k:<22}", "muted"))
            seg.append((f"{v}\n", None))

        h("VALIDATION")
        kv("Indicator", r.get("value"))
        kv("Type", r.get("type", "").upper())
        kv("Format valid", "yes" if r.get("valid") else "no")
        for key in ("version", "scope", "reverse_dns", "host", "hash_algorithm", "note"):
            if en.get(key):
                kv(key.replace("_", " ").title(), en[key])
        if "resolved_ips" in en:
            kv("Resolves to", ", ".join(en["resolved_ips"]) or "(does not resolve)")
        dns = en.get("dns")
        if dns:
            h(f"DNS RECORDS  (engine: {dns.get('engine')})")
            if not dns.get("records"):
                seg.append(("  No records returned\n", "muted"))
            for rt, vals in dns.get("records", {}).items():
                kv(rt, ", ".join(vals)[:400])
            for k, v in dns.get("errors", {}).items():
                kv(f"note ({k})", v)
        w = en.get("whois")
        if w:
            h(f"WHOIS  (source: {w.get('source', '-')})")
            if w.get("error"):
                seg.append((f"  Unavailable: {w['error']}\n", "warn"))
            for key in ("registrar", "org", "country", "creation_date", "expiration_date", "updated_date", "netname",
                        "netrange", "asn", "abuse_email"):
                if w.get(key):
                    kv(key.replace("_", " ").title(), w[key])
            if w.get("name_servers"):
                kv("Name servers", ", ".join(w["name_servers"][:6]))
            if en.get("domain_age_days") is not None:
                kv("Domain age", f"{en['domain_age_days']} days")
        h("HEURISTIC INDICATORS  (unconfirmed - require analyst validation)")
        if r.get("heuristics"):
            for item in r["heuristics"]:
                seg.append((f"  [+{item['points']:>2}] {item['reason']}\n", "warn"))
        else:
            seg.append(("  No heuristic red flags\n", "good"))
        h("THREAT INTELLIGENCE SUMMARY")
        for s in r.get("sources", []):
            tag = "bad" if s["status"] == "malicious" else "warn" if s["status"] == "suspicious" else \
                "good" if s["status"] == "clean" else "muted"
            seg.append((f"  {s['source']:<16} {STATUS_TEXT.get(s['status'], s['status']):<24} ", tag))
            seg.append((f"{s['detail']}\n", None))
        h("VERDICT")
        seg.append((f"  {r.get('verdict')}\n", "bad" if r.get("confirmed_malicious") else None))
        self.details.set_segments(seg)
        self.t_src.set_rows([{**s, "status_text": STATUS_TEXT.get(s["status"], s["status"]),
                              "sev": STATUS_SEV.get(s["status"], "Info")} for s in r.get("sources", [])],
                            keep_selection=False)
        self.raw.set_text((w or {}).get("raw", "No raw WHOIS data.") if w else "No WHOIS lookup performed.")
        self.tabs.set("Investigation")

    def _open_link(self, row):
        if row.get("link"):
            import webbrowser
            webbrowser.open(row["link"])

    def _load_hist(self, row):
        rec = self.c.db.get_ioc(row["id"])
        if not rec:
            return
        try:
            d = json.loads(rec["details_json"] or "{}")
        except json.JSONDecodeError:
            d = {}
        self.show_result({"value": rec["ioc_value"], "type": rec["ioc_type"], "valid": True,
                          "risk_level": rec["risk_level"], "risk_score": rec["risk_score"], "verdict": rec["verdict"],
                          "confirmed_malicious": bool(rec["confirmed_malicious"]),
                          "enrichment": d.get("enrichment", {}), "heuristics": d.get("heuristics", []),
                          "sources": d.get("sources", [])})

    def bulk(self):
        from gui.common import FormDialog
        dlg = FormDialog(self, "Bulk IOC analysis", [("iocs", "IOCs (one per line)", "text", "")], "Analyze")
        if not dlg.result or not dlg.result["iocs"].strip():
            return
        items = [x.strip() for x in dlg.result["iocs"].splitlines() if x.strip()][:50]
        valid = [x for x in items if detect_ioc_type(x)]
        if not valid:
            self.error("Bulk analysis", "No valid IOCs found.")
            return
        self.busy = True
        self.btn.configure(state="disabled")
        self.status.set(f"Bulk analysis of {len(valid)} IOC(s) ...", COLORS["accent"])
        whois = bool(self.whois.get())

        def work():
            return [self.c.ioc.analyze(v, True, whois) for v in valid]

        def done(results):
            self.busy = False
            self.btn.configure(state="normal")
            mal = sum(1 for r in results if r["confirmed_malicious"])
            self.status.set(f"Bulk done: {len(results)} analysed, {mal} confirmed malicious", "#22c55e")
            if results:
                self.show_result(max(results, key=lambda r: r["risk_score"]))
            self.refresh()

        self.c.run_task(work, on_done=done, on_error=self._failed)
