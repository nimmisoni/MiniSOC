"""
Scan orchestration: runs integrations, normalizes results, persists them to
SQLite and raises alerts. GUI pages call these methods from worker threads.
"""
from __future__ import annotations

from typing import Callable

from core.config import severity_rank
from core.event_manager import SCAN_FINISHED
from core.logger import get_logger
from core.tool_manager import ToolNotAvailable
from core.validators import ValidationError
from integrations.gobuster_integration import GobusterScanner
from integrations.harvester_integration import HarvesterScanner
from integrations.nikto_integration import NiktoScanner
from integrations.nmap_integration import NmapScanner, classify_port
from integrations.nuclei_integration import NucleiScanner
from integrations.whatweb_integration import WhatWebScanner
from integrations.whois_dns import crtsh_subdomains, dns_lookup, hackertarget_hosts, whois_lookup

log = get_logger("scans")

WEB_TOOLS = ["whatweb", "nikto", "gobuster", "nuclei"]


class ScanService:
    def __init__(self, controller):
        self.c = controller
        self.db = controller.db
        tools = controller.tools
        self.nmap = NmapScanner(tools)
        self.nikto = NiktoScanner(tools)
        self.gobuster = GobusterScanner(tools)
        self.whatweb = WhatWebScanner(tools)
        self.nuclei = NucleiScanner(tools)
        self.harvester = HarvesterScanner(tools)
        self._cancel_web = False

    def _timeout(self, key: str, default: int) -> int:
        return self.db.get_int_setting(key, default)

    # ------------------------------------------------------------------ Nmap
    def run_nmap(self, target: str, profile: str, ports: str, timing: str, skip_ping: bool,
                 scripts: bool, on_line: Callable[[str], None] | None = None) -> dict:
        if not self.c.tools.is_available("nmap"):
            raise ToolNotAvailable(self.c.tools.install_hint("nmap"))
        args, _ = self.nmap.build_args(target, profile, ports, timing, skip_ping, scripts)
        scan_id = self.db.create_scan("nmap", profile, target, "nmap " + " ".join(args), self.c.user_id)
        try:
            res = self.nmap.scan(target, profile, ports, timing, skip_ping, scripts,
                                 timeout=self._timeout("nmap_timeout", 900), on_line=on_line)
        except Exception as exc:
            self.db.finish_scan(scan_id, "Error", None, str(exc))
            raise
        open_ports = 0
        hosts_up = sum(1 for h in res["hosts"] if h["state"] == "up")
        for h in res["hosts"]:
            for p in h["ports"]:
                if p["state"] != "open":
                    continue
                open_ports += 1
                sev, why = classify_port(p)
                svc = " ".join(x for x in (p["service"], p["product"], p["version"]) if x)
                self.db.add_finding(scan_id, "nmap", h["address"], f"Open port {p['port']}/{p['protocol']} {svc}",
                                    sev, why, "; ".join(p["scripts"])[:2000], "", p["port"], p["service"])
                if severity_rank(sev) >= severity_rank("High"):
                    self.c.alerts.raise_alert(sev, "Exposed Service",
                                              f"{h['address']} exposes {p['port']}/{p['protocol']} ({svc}): {why}",
                                              "Nmap Scanner", src_ip=h["address"], related_table="scan_results",
                                              related_id=scan_id)
        status = "Cancelled" if res["cancelled"] else "Timeout" if res["timed_out"] else \
            "Completed" if res["returncode"] == 0 else "Error"
        summary = f"{hosts_up} host(s) up, {open_ports} open port(s)"
        if res.get("error"):
            summary += f" - {res['error']}"
        if status == "Error" and res.get("stderr"):
            summary += f" - {res['stderr'].strip()[:200]}"
        self.db.finish_scan(scan_id, status, res["returncode"], summary, res["stdout"] + "\n" + res["stderr"],
                            {"hosts": res["hosts"], "stats": res["stats"], "warnings": res["warnings"]},
                            command=res["command"])
        res.update(scan_id=scan_id, status=status, summary=summary)
        self.c.events.publish(SCAN_FINISHED, {"tool": "nmap", "scan_id": scan_id})
        return res

    # ------------------------------------------------------------- Web tools
    def cancel_web(self) -> None:
        self._cancel_web = True
        for s in (self.nikto, self.gobuster, self.whatweb, self.nuclei):
            s.cancel()

    def run_web_tool(self, tool: str, url: str, options: dict,
                     on_line: Callable[[str], None] | None = None) -> dict:
        if tool not in WEB_TOOLS:
            raise ValidationError(f"Unknown tool {tool}")
        if not self.c.tools.is_available(tool):
            raise ToolNotAvailable(self.c.tools.install_hint(tool))
        scan_id = self.db.create_scan(tool, "web", url, "", self.c.user_id)
        try:
            if tool == "nikto":
                res = self.nikto.scan(url, self._timeout("nikto_timeout", 1200), options.get("nikto_tuning", ""),
                                      on_line)
            elif tool == "gobuster":
                res = self.gobuster.scan(url, options.get("wordlist") or self.db.get_setting("gobuster_wordlist"),
                                         int(options.get("threads") or self.db.get_int_setting("gobuster_threads", 10)),
                                         options.get("extensions", ""), self._timeout("gobuster_timeout", 900),
                                         on_line=on_line)
            elif tool == "whatweb":
                res = self.whatweb.scan(url, int(options.get("aggression", 1)), self._timeout("whatweb_timeout", 180),
                                        on_line)
            else:
                res = self.nuclei.scan(url, options.get("nuclei_severity", "low,medium,high,critical"),
                                       options.get("nuclei_tags", ""), int(options.get("rate_limit", 50)),
                                       self._timeout("nuclei_timeout", 1800), on_line)
        except Exception as exc:
            self.db.finish_scan(scan_id, "Error", None, str(exc))
            raise
        counts: dict[str, int] = {}
        for f in res["findings"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
            self.db.add_finding(scan_id, tool, url, f["title"], f["severity"], f.get("description", ""),
                                f.get("evidence", ""), f.get("reference", ""))
            if severity_rank(f["severity"]) >= severity_rank("High"):
                self.c.alerts.raise_alert(f["severity"], "Web Vulnerability", f"[{tool}] {f['title']} on {url}",
                                          "Vulnerability Scanner", related_table="scan_results",
                                          related_id=scan_id)
        status = "Cancelled" if res.get("cancelled") else "Timeout" if res.get("timed_out") else \
            "Completed" if res.get("returncode") in (0, 1) else "Error"
        summary = f"{len(res['findings'])} finding(s): " + ", ".join(f"{k}={v}" for k, v in sorted(
            counts.items(), key=lambda kv: -severity_rank(kv[0]))) if res["findings"] else "No findings"
        if res.get("error"):
            summary += f" - {res['error']}"
        self.db.finish_scan(scan_id, status, res.get("returncode"), summary, res.get("raw", ""),
                            {"findings": res["findings"], "technologies": res.get("technologies")},
                            command=res.get("command", ""))
        res.update(scan_id=scan_id, status=status, summary=summary, tool=tool)
        self.c.events.publish(SCAN_FINISHED, {"tool": tool, "scan_id": scan_id})
        return res

    def run_web_scan(self, url: str, tools: list[str], options: dict,
                     on_line: Callable[[str], None] | None = None,
                     on_progress: Callable[[str, int, int], None] | None = None) -> list[dict]:
        self._cancel_web = False
        results = []
        for i, tool in enumerate(tools, start=1):
            if self._cancel_web:
                break
            if on_progress:
                on_progress(tool, i, len(tools))
            if on_line:
                on_line(f"\n===== [{i}/{len(tools)}] Running {tool} against {url} =====")
            try:
                results.append(self.run_web_tool(tool, url, options, on_line))
            except ToolNotAvailable as exc:
                if on_line:
                    on_line(f"[!] {exc}")
                results.append({"tool": tool, "status": "Not installed", "findings": [], "summary": str(exc)})
            except ValidationError as exc:
                if on_line:
                    on_line(f"[!] {tool}: {exc}")
                results.append({"tool": tool, "status": "Invalid input", "findings": [], "summary": str(exc)})
        return results

    # ------------------------------------------------------------------ OSINT
    def run_osint(self, domain: str, do_whois: bool, do_dns: bool, do_harvester: bool, do_crtsh: bool,
                  do_whatweb: bool, sources: str, on_line: Callable[[str], None] | None = None) -> dict:
        scan_id = self.db.create_scan("osint", "domain recon", domain, "", self.c.user_id)
        out: dict = {"domain": domain, "whois": {}, "dns": {}, "emails": [], "hosts": [], "ips": [], "urls": [],
                     "asns": [], "subdomains": [], "technologies": [], "errors": []}
        say = on_line or (lambda _m: None)
        try:
            if do_whois:
                say("[*] WHOIS lookup ...")
                out["whois"] = whois_lookup(domain, self.c.tools)
                say(f"    source: {out['whois'].get('source')}  registrar: {out['whois'].get('registrar', '-')}")
            if do_dns:
                say("[*] DNS record lookup ...")
                out["dns"] = dns_lookup(domain, self.c.tools)
                for rt, vals in out["dns"].get("records", {}).items():
                    say(f"    {rt}: {', '.join(vals)[:200]}")
            if do_crtsh:
                say("[*] Certificate Transparency (crt.sh) subdomain search ...")
                ct = crtsh_subdomains(domain)
                out["subdomains"] = ct.get("subdomains", [])
                if ct.get("error"):
                    out["errors"].append(ct["error"])
                    say(f"    {ct['error']}")
                say(f"    {len(out['subdomains'])} subdomain(s) found")
                say("[*] HackerTarget passive host search ...")
                ht = hackertarget_hosts(domain)
                out["hosts"] = sorted(set(out["hosts"]) | set(ht.get("hosts", [])))
                if ht.get("error"):
                    out["errors"].append(ht["error"])
                    say(f"    {ht['error']}")
                else:
                    say(f"    {len(ht['hosts'])} host(s) found")
            if do_harvester:
                if self.c.tools.is_available("theHarvester"):
                    say(f"[*] theHarvester ({sources}) ...")
                    h = self.harvester.run(domain, sources or self.db.get_setting("harvester_sources"),
                                           timeout=self._timeout("harvester_timeout", 600), on_line=on_line)
                    for k in ("emails", "hosts", "ips", "urls", "asns"):
                        out[k] = sorted(set(out[k]) | set(h.get(k, [])))
                    if h.get("error"):
                        out["errors"].append(h["error"])
                else:
                    out["errors"].append("theHarvester not installed - used built-in passive sources instead")
                    say("[!] theHarvester not installed - using the built-in crt.sh / HackerTarget sources. "
                        "Install it from Settings > Tools > Install missing tools.")
                    if not do_crtsh:
                        ct = crtsh_subdomains(domain)
                        out["subdomains"] = ct.get("subdomains", [])
                        ht = hackertarget_hosts(domain)
                        out["hosts"] = sorted(set(out["hosts"]) | set(ht.get("hosts", [])))
            if do_whatweb:
                if self.c.tools.is_available("whatweb"):
                    say("[*] WhatWeb technology fingerprint ...")
                    w = self.whatweb.scan(domain, 1, self._timeout("whatweb_timeout", 180), on_line)
                    out["technologies"] = w.get("technologies", [])
                else:
                    out["errors"].append("WhatWeb not installed")
                    say("[!] " + self.c.tools.install_hint("whatweb"))
        except Exception as exc:
            self.db.finish_scan(scan_id, "Error", None, str(exc), result=out)
            raise
        hosts = sorted(set(out["hosts"]) | set(out["subdomains"]))
        summary = (f"{len(out['emails'])} email(s), {len(hosts)} host/subdomain(s), "
                   f"{len(out['dns'].get('records', {})) if out['dns'] else 0} DNS record type(s), "
                   f"{len(out['technologies'])} technologies")
        self.db.finish_scan(scan_id, "Completed", 0, summary, "", out)
        out.update(scan_id=scan_id, summary=summary)
        self.c.events.publish(SCAN_FINISHED, {"tool": "osint", "scan_id": scan_id})
        return out
