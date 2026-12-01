"""Settings page: general, detection thresholds, API keys, tools, scope, account, database."""
from __future__ import annotations

import platform
import sys
import time
from tkinter import messagebox

from core.config import DB_PATH, DEFAULT_SETTINGS
from core.database import DatabaseError
from core.tool_manager import PYTHON_LIBS, TOOLS, is_admin, python_lib_status
from gui.common import (COLORS, DataTable, PageBase, TextView, ask_open_file, ask_save_file, button, entry, fmt_bytes,
                        label, option, panel, tabview)
from gui.compat import ctk

THRESHOLDS = [
    ("bruteforce_threshold", "Failed logins before brute-force alert"),
    ("bruteforce_window_seconds", "Brute-force time window (seconds)"),
    ("portscan_threshold", "Distinct ports for port-scan alert"),
    ("portscan_window_seconds", "Port-scan window (seconds)"),
    ("synflood_threshold", "SYN packets / 10s for SYN-flood alert"),
    ("icmpflood_threshold", "ICMP packets / 10s for ICMP-flood alert"),
    ("dns_query_length_threshold", "DNS query length for tunneling alert"),
    ("http_404_threshold", "HTTP 404s / 60s for directory brute force"),
    ("exfil_bytes_threshold", "Bytes / 60s for large-transfer alert"),
]
TIMEOUTS = [("nmap_timeout", "Nmap"), ("nikto_timeout", "Nikto"), ("gobuster_timeout", "Gobuster"),
            ("whatweb_timeout", "WhatWeb"), ("nuclei_timeout", "Nuclei"), ("harvester_timeout", "theHarvester"),
            ("tshark_max_duration", "TShark max capture")]
API_KEYS = [("api_virustotal", "VirusTotal API key", "https://www.virustotal.com/gui/my-apikey"),
            ("api_abuseipdb", "AbuseIPDB API key", "https://www.abuseipdb.com/account/api"),
            ("api_otx", "AlienVault OTX API key", "https://otx.alienvault.com/api"),
            ("api_abusech", "abuse.ch Auth-Key (URLhaus/MalwareBazaar)", "https://auth.abuse.ch/")]


class SettingsPage(PageBase):
    title = "Settings"
    subtitle = "Configuration, integrations and tool status"

    def build(self):
        db = self.c.db
        tabs = tabview(self.body)
        tabs.pack(fill="both", expand=True)
        self.tabs = tabs
        t = {n: tabs.add(n) for n in ("General", "Detection", "API Keys", "Tools", "Authorized Scope", "Account",
                                      "Database")}
        self.fields: dict[str, ctk.CTkEntry] = {}

        # ---------------- General
        g = panel(t["General"])
        g.pack(fill="x", pady=6)
        self._row(g, "analyst_name", "Analyst name (used in reports)")
        self._row(g, "dashboard_refresh_seconds", "Dashboard refresh (seconds)")
        self._row(g, "event_retention_days", "Delete network/log events older than (days, 0 = keep)")
        self._row(g, "harvester_sources", "Default theHarvester sources")
        self._row(g, "gobuster_wordlist", "Default Gobuster wordlist")
        self._row(g, "gobuster_threads", "Default Gobuster threads")
        self._row(g, "default_interface", "Default monitoring interface")
        r = ctk.CTkFrame(g, fg_color="transparent")
        r.pack(fill="x", padx=12, pady=4)
        label(r, "Auto-create incidents for High alerts", 12).pack(side="left")
        self.auto_inc = option(r, ["Yes", "No (Critical only)"], width=170)
        self.auto_inc.set("Yes" if db.get_setting("auto_incident_high") == "1" else "No (Critical only)")
        self.auto_inc.pack(side="right")
        r = ctk.CTkFrame(g, fg_color="transparent")
        r.pack(fill="x", padx=12, pady=4)
        label(r, "Appearance (restart required)", 12).pack(side="left")
        self.appearance = option(r, ["dark", "light"], width=170)
        self.appearance.set(db.get_setting("appearance_mode", "dark"))
        self.appearance.pack(side="right")
        button(t["General"], "Save general settings", self.save_general, "success", 200).pack(anchor="w", pady=8)

        # ---------------- Detection
        d = panel(t["Detection"])
        d.pack(fill="x", pady=6)
        for key, text in THRESHOLDS:
            self._row(d, key, text)
        label(d, "Tool timeouts (seconds)", 13, "bold").pack(anchor="w", padx=12, pady=(10, 2))
        for key, text in TIMEOUTS:
            self._row(d, key, text)
        bb = ctk.CTkFrame(t["Detection"], fg_color="transparent")
        bb.pack(fill="x", pady=8)
        button(bb, "Save detection settings", lambda: self.save_keys([k for k, _ in THRESHOLDS + TIMEOUTS], True),
               "success", 210).pack(side="left")
        button(bb, "Restore defaults", self.restore_detection, "secondary", 150).pack(side="left", padx=8)

        # ---------------- API keys
        a = panel(t["API Keys"])
        a.pack(fill="x", pady=6)
        label(a, "Keys are stored locally in the SQLite settings table. Free tiers are sufficient for demonstrations. "
                 "Without keys, IOC results are clearly marked as UNKNOWN / unconfirmed.", 11, color=COLORS["muted"],
              anchor="w", justify="left", wraplength=900).pack(fill="x", padx=12, pady=(8, 4))
        for key, text, url in API_KEYS:
            self._row(a, key, text, secret=True, hint=url)
        self._row(a, "geoip_db_path", "GeoLite2 .mmdb database path (optional)", browse=True)
        bb = ctk.CTkFrame(t["API Keys"], fg_color="transparent")
        bb.pack(fill="x", pady=8)
        button(bb, "Save API keys", lambda: self.save_keys([k for k, _, _ in API_KEYS] + ["geoip_db_path"]),
               "success", 160).pack(side="left")
        self.show_keys = False
        button(bb, "Show / hide keys", self.toggle_keys, "secondary", 150).pack(side="left", padx=8)

        # ---------------- Tools
        tb = ctk.CTkFrame(t["Tools"], fg_color="transparent")
        tb.pack(fill="x", pady=4)
        button(tb, "↻ Re-check tools", self.recheck, "primary", 150).pack(side="left")
        label(tb, "Custom path for selected tool:", 11).pack(side="left", padx=(16, 4))
        self.custom_path = entry(tb, "/opt/tool/bin/tool", width=280)
        self.custom_path.pack(side="left")
        button(tb, "...", self._browse_tool, "secondary", 34).pack(side="left", padx=2)
        button(tb, "Set path", self.set_tool_path, "secondary", 90).pack(side="left", padx=4)
        button(tb, "Clear path", self.clear_tool_path, "secondary", 100).pack(side="left", padx=4)
        split = ctk.CTkFrame(t["Tools"], fg_color="transparent")
        split.pack(fill="both", expand=True)
        split.grid_columnconfigure(0, weight=3)
        split.grid_columnconfigure(1, weight=2)
        split.grid_rowconfigure(0, weight=1)
        split.grid_rowconfigure(1, weight=1)
        self.t_tools = DataTable(split, [("name", "Tool", 110), ("state", "Status", 90), ("version", "Version", 90),
                                         ("module", "Used by", 170), ("path", "Path", 260)], height=9,
                                 severity_key="sev", selectmode="browse", on_select=self._tool_selected)
        self.t_tools.grid(row=0, column=0, sticky="nsew")
        self.t_libs = DataTable(split, [("name", "Python library", 120), ("state", "Status", 90),
                                        ("purpose", "Purpose", 380)], height=8, severity_key="sev")
        self.t_libs.grid(row=1, column=0, sticky="nsew", pady=(6, 0))
        self.tool_help = TextView(split, height=300, mono_font=True)
        self.tool_help.grid(row=0, column=1, rowspan=2, sticky="nsew", padx=(6, 0))

        # ---------------- Scope
        s = panel(t["Authorized Scope"])
        s.pack(fill="both", expand=True, pady=6)
        label(s, "Authorized targets - one per line (IP, CIDR, domain or *.domain). When this list is not empty, "
                 "active scans (Nmap, web scanners, WhatWeb) are BLOCKED for targets outside it. Every scan also "
                 "requires explicit confirmation, which is written to the audit log.", 11, color=COLORS["muted"],
              anchor="w", justify="left", wraplength=900).pack(fill="x", padx=12, pady=8)
        self.scope_txt = ctk.CTkTextbox(s, height=260, fg_color=COLORS["input"], text_color=COLORS["text"])
        self.scope_txt.pack(fill="both", expand=True, padx=12, pady=4)
        self.scope_txt.insert("1.0", db.get_setting("authorized_scope", "") or
                              "# Examples (remove the # to activate)\n# 192.168.56.0/24\n# *.lab.local\n"
                              "# testphp.vulnweb.com\n# scanme.nmap.org\n")
        button(s, "Save scope", self.save_scope, "success", 140).pack(anchor="w", padx=12, pady=8)

        # ---------------- Account
        ac = panel(t["Account"])
        ac.pack(fill="x", pady=6)
        user = self.c.current_user or {}
        label(ac, f"Signed in as: {user.get('username', '-')}   role: {user.get('role', '-')}   last login: "
                  f"{user.get('last_login') or 'first login'}", 12, anchor="w").pack(fill="x", padx=12, pady=8)
        self.pw_old = self._pw_row(ac, "Current password")
        self.pw_new = self._pw_row(ac, "New password (min 8)")
        self.pw_new2 = self._pw_row(ac, "Confirm new password")
        button(ac, "Change password", self.change_password, "success", 160).pack(anchor="w", padx=12, pady=8)
        label(ac, "Add analyst account", 13, "bold").pack(anchor="w", padx=12, pady=(10, 2))
        nr = ctk.CTkFrame(ac, fg_color="transparent")
        nr.pack(fill="x", padx=12, pady=(2, 12))
        self.new_user = entry(nr, "username", width=160)
        self.new_user.pack(side="left")
        self.new_user_pw = entry(nr, "password (min 8)", width=160, show="*")
        self.new_user_pw.pack(side="left", padx=6)
        self.new_role = option(nr, ["analyst", "admin"], width=110)
        self.new_role.pack(side="left")
        button(nr, "Create user", self.create_user, "primary", 120).pack(side="left", padx=6)

        # ---------------- Database
        dbp = panel(t["Database"])
        dbp.pack(fill="x", pady=6)
        self.db_info = label(dbp, "", 12, anchor="w", justify="left")
        self.db_info.pack(fill="x", padx=12, pady=8)
        br = ctk.CTkFrame(dbp, fg_color="transparent")
        br.pack(fill="x", padx=12, pady=(0, 12))
        button(br, "Backup database...", self.backup, "primary", 170).pack(side="left")
        button(br, "Purge old events now", self.purge, "secondary", 180).pack(side="left", padx=6)
        button(br, "Clear network events", lambda: self.clear("network_events"), "danger", 180).pack(side="left",
                                                                                                    padx=6)
        button(br, "Clear IOC history", lambda: self.clear("ioc_analysis"), "danger", 160).pack(side="left", padx=6)
        sysinfo = (f"Python {sys.version.split()[0]} on {platform.system()} {platform.release()}  |  "
                   f"Privileges: {'root/Administrator' if is_admin() else 'standard user'}")
        label(dbp, sysinfo, 11, color=COLORS["muted"], anchor="w").pack(fill="x", padx=12, pady=(0, 10))

    # ------------------------------------------------------------ helpers
    def _row(self, master, key: str, text: str, secret: bool = False, hint: str = "", browse: bool = False):
        r = ctk.CTkFrame(master, fg_color="transparent")
        r.pack(fill="x", padx=12, pady=3)
        label(r, text, 12, anchor="w").pack(side="left")
        if hint:
            label(r, f"  ({hint})", 10, color=COLORS["muted"]).pack(side="left")
        if browse:
            button(r, "...", lambda k=key: self._browse(k), "secondary", 34).pack(side="right", padx=(4, 0))
        e = entry(r, "", width=360, show="*" if secret else "")
        e.insert(0, self.c.db.get_setting(key, "") or "")
        e.pack(side="right")
        e.secret = secret  # type: ignore[attr-defined]
        self.fields[key] = e

    def _pw_row(self, master, text):
        r = ctk.CTkFrame(master, fg_color="transparent")
        r.pack(fill="x", padx=12, pady=3)
        label(r, text, 12).pack(side="left")
        e = entry(r, "", width=260, show="*")
        e.pack(side="right")
        return e

    def _browse(self, key):
        p = ask_open_file(self, "Select file")
        if p:
            self.fields[key].delete(0, "end")
            self.fields[key].insert(0, p)

    def save_keys(self, keys, numeric: bool = False):
        for k in keys:
            v = self.fields[k].get().strip()
            if numeric:
                try:
                    if int(v) < 0:
                        raise ValueError
                except ValueError:
                    self.error("Invalid value", f"{k} must be a positive whole number.")
                    return
            self.c.db.set_setting(k, v)
        self.toast("Settings saved", "ok")
        self.info("Settings", "Settings saved. Detection thresholds apply the next time monitoring is started.")

    def save_general(self):
        self.save_keys(["analyst_name", "dashboard_refresh_seconds", "event_retention_days", "harvester_sources",
                        "gobuster_wordlist", "gobuster_threads", "default_interface"])
        self.c.db.set_setting("auto_incident_high", "1" if self.auto_inc.get() == "Yes" else "0")
        self.c.db.set_setting("appearance_mode", self.appearance.get())
        try:
            secs = max(2, int(self.c.db.get_setting("dashboard_refresh_seconds", "5")))
            dash = self.app.pages.get("dashboard")
            if dash:
                dash.refresh_ms = secs * 1000
        except ValueError:
            pass

    def restore_detection(self):
        for k, _ in THRESHOLDS + TIMEOUTS:
            self.fields[k].delete(0, "end")
            self.fields[k].insert(0, DEFAULT_SETTINGS[k])
        self.save_keys([k for k, _ in THRESHOLDS + TIMEOUTS], True)

    def toggle_keys(self):
        self.show_keys = not self.show_keys
        for e in self.fields.values():
            if getattr(e, "secret", False):
                e.configure(show="" if self.show_keys else "*")

    def save_scope(self):
        text = self.scope_txt.get("1.0", "end").strip()
        self.c.db.set_setting("authorized_scope", text)
        n = len(self.c.scope_entries())
        self.info("Authorized scope", f"{n} active scope entr{'y' if n == 1 else 'ies'} saved." +
                  ("" if n else "\nNo active entries: every scan will still require explicit confirmation."))

    # --------------------------------------------------------------- tools
    def refresh(self):
        st = self.c.tools.status()
        rows = []
        for name in TOOLS:
            info = st.get(name)
            if info is None:
                rows.append({"name": name, "state": "checking", "sev": "Info", "version": "", "module": "", "path": ""})
            else:
                rows.append({"name": name, "state": "Installed" if info.available else "Missing",
                             "sev": "Low" if info.available else "High", "version": info.version,
                             "module": info.module, "path": info.path or "(not found in PATH)"})
        self.t_tools.set_rows(rows)
        libs = python_lib_status()
        self.t_libs.set_rows([{"name": k, "state": "Installed" if v else "Missing", "sev": "Low" if v else "Medium",
                               "purpose": PYTHON_LIBS[k]} for k, v in libs.items()])
        if not self.t_tools.selected():
            missing = [r["name"] for r in rows if r["state"] == "Missing"]
            text = ("All external tools detected." if not missing else
                    "Missing tools: " + ", ".join(missing) + "\n\nSelect a tool to see installation instructions.")
            text += ("\n\nMiniSOC looks for tools in the system PATH. If a tool is installed elsewhere, select it and "
                     "set a custom path.\n\nOn Kali Linux all tools can be installed with:\n  sudo apt update && "
                     "sudo apt install -y nmap tshark nikto gobuster whatweb nuclei theharvester whois dnsutils")
            self.tool_help.set_text(text)
        size = self.c.db.size_bytes()
        counts = {t: self.c.db.scalar(f"SELECT COUNT(*) FROM {t}") for t in (
            "alerts", "incidents", "scan_results", "vulnerability_findings", "ioc_analysis", "network_events",
            "log_events", "packet_captures", "reports", "users")}
        self.db_info.configure(text=f"Database: {DB_PATH}\nSize: {fmt_bytes(size)}\n\n" +
                               "\n".join(f"{k:<24} {v}" for k, v in counts.items()))

    def _tool_selected(self, sel):
        if not sel:
            return
        name = sel[0]["name"]
        info = self.c.tools.info(name)
        lines = [f"{name} - {TOOLS[name]['description']}", f"Used by: {TOOLS[name]['module']}", "",
                 f"Status : {'INSTALLED' if info.available else 'NOT INSTALLED'}", f"Path   : {info.path or '-'}",
                 f"Version: {info.version or '-'}", "", "Installation:"]
        for os_name, cmd in TOOLS[name]["install"].items():
            lines.append(f"  [{os_name}]\n    {cmd}")
        custom = self.c.db.get_setting(f"tool_path_{name}", "")
        lines += ["", f"Custom path: {custom or '(none)'}"]
        self.tool_help.set_text("\n".join(lines))
        self.custom_path.delete(0, "end")
        if custom:
            self.custom_path.insert(0, custom)

    def _browse_tool(self):
        p = ask_open_file(self, "Select tool executable")
        if p:
            self.custom_path.delete(0, "end")
            self.custom_path.insert(0, p)

    def set_tool_path(self):
        sel = self.t_tools.selected()
        if not sel:
            self.error("Tools", "Select a tool in the table first.")
            return
        self.c.db.set_setting(f"tool_path_{sel[0]['name']}", self.custom_path.get().strip())
        self.recheck()

    def clear_tool_path(self):
        sel = self.t_tools.selected()
        if sel:
            self.c.db.set_setting(f"tool_path_{sel[0]['name']}", "")
            self.custom_path.delete(0, "end")
            self.recheck()

    def recheck(self):
        self.toast("Detecting security tools ...")
        self.c.run_task(self.c.detect_tools, on_done=lambda _s: (self.refresh(), self.toast("Tool detection complete",
                                                                                            "ok")))

    # ------------------------------------------------------------- account
    def change_password(self):
        user = self.c.current_user
        if not user:
            return
        if self.pw_new.get() != self.pw_new2.get():
            self.error("Password", "New passwords do not match.")
            return
        try:
            ok = self.c.db.change_password(user["username"], self.pw_old.get(), self.pw_new.get())
        except DatabaseError as exc:
            self.error("Password", exc)
            return
        if not ok:
            self.error("Password", "Current password is incorrect.")
            return
        for e in (self.pw_old, self.pw_new, self.pw_new2):
            e.delete(0, "end")
        self.info("Password", "Password changed successfully.")

    def create_user(self):
        if (self.c.current_user or {}).get("role") != "admin":
            self.error("Users", "Only administrators can create accounts.")
            return
        try:
            self.c.db.create_user(self.new_user.get(), self.new_user_pw.get(), self.new_role.get())
        except DatabaseError as exc:
            self.error("Users", exc)
            return
        self.info("Users", f"User '{self.new_user.get()}' created.")
        self.new_user.delete(0, "end")
        self.new_user_pw.delete(0, "end")

    # ------------------------------------------------------------ database
    def backup(self):
        dest = ask_save_file(self, "Backup database", ".db", (("SQLite DB", "*.db"),),
                             f"minisoc_backup_{time.strftime('%Y%m%d_%H%M%S')}.db")
        if dest:
            self.c.db.backup(dest)
            self.info("Backup", f"Database backed up to\n{dest}")

    def purge(self):
        n = self.c.purge_old_events()
        self.info("Purge", f"Removed {n} old event(s).")
        self.refresh()

    def clear(self, table):
        if messagebox.askyesno("Clear", f"Permanently delete all rows from {table}? This cannot be undone.",
                               parent=self):
            self.c.db.clear_table(table)
            self.refresh()
