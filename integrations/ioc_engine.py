"""
Indicator of Compromise (IOC) analysis engine.

Steps for each IOC:
 1. Refang + validate + detect type (IP / domain / URL / MD5 / SHA1 / SHA256)
 2. Local enrichment: DNS resolution, reverse DNS, WHOIS, GeoIP
 3. Heuristic checks (clearly labelled as *unconfirmed*)
 4. Threat-intel lookups run concurrently with asyncio
 5. Risk scoring - only threat-intel results can mark an IOC as
    "confirmed malicious"; missing/unavailable data is shown as such.
"""
from __future__ import annotations

import asyncio
import ipaddress
import re
from urllib.parse import urlparse

from core.logger import get_logger
from core.validators import detect_ioc_type, is_ip, is_private_ip, refang
from integrations.intel_feeds import shodan_internetdb
from integrations.threat_intel import SourceResult, ThreatIntel
from integrations.whois_dns import dns_lookup, domain_age_days, resolve_host, reverse_dns, whois_lookup

log = get_logger("ioc")

SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "work", "click", "country", "kim",
                   "loan", "men", "date", "racing", "review", "stream", "gdn", "rest", "cam", "icu", "monster"}
PHISH_WORDS = re.compile(r"(login|signin|verify|account|update|secure|banking|paypal|wallet|password|confirm|"
                         r"webscr|office365|microsoft|apple-id|support-)", re.I)
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "is.gd", "ow.ly", "buff.ly", "cutt.ly", "rb.gy"}


def heuristics(ioc_type: str, value: str, enrichment: dict) -> list[tuple[int, str]]:
    """Return list of (points, reason). These are indicators, NOT confirmation."""
    out: list[tuple[int, str]] = []
    host = value
    if ioc_type == "url":
        p = urlparse(value)
        host = (p.hostname or "").lower()
        if is_ip(host):
            out.append((20, "URL uses a raw IP address instead of a domain name"))
        if "@" in p.netloc:
            out.append((25, "URL contains '@' (credential/obfuscation trick)"))
        if len(value) > 120:
            out.append((10, f"Very long URL ({len(value)} characters)"))
        if p.scheme == "http" and PHISH_WORDS.search(value):
            out.append((15, "Credential-related keywords over unencrypted HTTP"))
        elif PHISH_WORDS.search(p.path + p.query):
            out.append((10, "Phishing-related keywords in URL path"))
        if p.port and p.port not in (80, 443, 8080, 8443):
            out.append((10, f"Unusual port {p.port}"))
        if host in URL_SHORTENERS:
            out.append((10, "URL shortener hides the real destination"))
        if re.search(r"\.(exe|scr|bat|ps1|vbs|js|jar|apk|msi|dll|hta)(\?|$)", p.path, re.I):
            out.append((20, "URL points directly to an executable/script file"))
    if ioc_type in ("domain", "url") and host and not is_ip(host):
        labels = host.split(".")
        tld = labels[-1]
        if tld in SUSPICIOUS_TLDS:
            out.append((15, f"Top-level domain .{tld} is frequently abused"))
        if host.startswith("xn--") or ".xn--" in host:
            out.append((20, "Punycode / internationalized domain (possible homograph attack)"))
        if len(labels) > 4:
            out.append((10, f"Many subdomain levels ({len(labels)})"))
        if sum(c.isdigit() for c in labels[0]) > 5 or len(labels[0]) > 30:
            out.append((10, "Random-looking / algorithmically generated label"))
        if host.count("-") >= 3:
            out.append((10, "Many hyphens in domain name"))
        age = enrichment.get("domain_age_days")
        if age is not None and age < 30:
            out.append((25, f"Domain registered only {age} days ago"))
        elif age is not None and age < 180:
            out.append((10, f"Recently registered domain ({age} days)"))
        if enrichment.get("dns", {}).get("errors", {}).get("NXDOMAIN"):
            out.append((5, "Domain does not resolve (NXDOMAIN)"))
    return out


class IOCAnalyzer:
    def __init__(self, controller):
        self.c = controller
        self.intel = ThreatIntel(lambda k: (controller.db.get_setting(k, "") or "").strip())

    # ----------------------------------------------------------- helpers
    def _intel_jobs(self, ioc_type: str, value: str) -> list:
        ti = self.intel
        jobs = [lambda: ti.virustotal(ioc_type if ioc_type in ("ip", "domain", "url") else "file", value)]
        if ioc_type == "ip":
            jobs += [lambda: ti.abuseipdb(value), lambda: ti.otx("ip", value), lambda: shodan_internetdb(value)]
        elif ioc_type == "domain":
            jobs += [lambda: ti.otx("domain", value), lambda: ti.urlhaus("domain", value)]
        elif ioc_type == "url":
            jobs += [lambda: ti.otx("url", value), lambda: ti.urlhaus("url", value)]
        else:
            jobs += [lambda: ti.otx(ioc_type, value), lambda: ti.malwarebazaar(value)]
        return jobs

    async def _gather(self, jobs) -> list[SourceResult]:
        loop = asyncio.get_running_loop()
        tasks = [loop.run_in_executor(None, j) for j in jobs]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        out = []
        for r in results:
            if isinstance(r, Exception):
                out.append(SourceResult("unknown", "error", 0, str(r)))
            else:
                out.append(r)
        return out

    # ----------------------------------------------------------- main API
    def analyze(self, raw_value: str, save: bool = True, do_whois: bool = True) -> dict:
        value = refang(raw_value)
        ioc_type = detect_ioc_type(value)
        if ioc_type is None:
            return {"value": raw_value, "type": "invalid", "valid": False, "risk_level": "Unknown", "risk_score": 0,
                    "verdict": "Invalid IOC format - expected IP, domain, URL, MD5, SHA1 or SHA256",
                    "confirmed_malicious": False, "enrichment": {}, "heuristics": [], "sources": []}
        if ioc_type == "domain":
            value = value.lower().rstrip(".")
        if ioc_type in ("md5", "sha1", "sha256"):
            value = value.lower()

        enrichment: dict = {}
        tools = self.c.tools
        if ioc_type == "ip":
            ip = ipaddress.ip_address(value)
            enrichment["version"] = f"IPv{ip.version}"
            enrichment["private"] = is_private_ip(value)
            enrichment["scope"] = ("loopback" if ip.is_loopback else "private" if ip.is_private else
                                   "multicast" if ip.is_multicast else "reserved" if ip.is_reserved else "public")
            enrichment["reverse_dns"] = reverse_dns(value) or "(no PTR record)"
            if not enrichment["private"] and do_whois:
                enrichment["whois"] = whois_lookup(value, tools)
        elif ioc_type in ("domain", "url"):
            host = value if ioc_type == "domain" else (urlparse(value).hostname or "")
            enrichment["host"] = host
            if host and not is_ip(host):
                enrichment["dns"] = dns_lookup(host, tools, record_types=["A", "AAAA", "MX", "NS", "TXT"])
                enrichment["resolved_ips"] = resolve_host(host)
                if do_whois:
                    labels = host.split(".")
                    reg = ".".join(labels[-2:]) if len(labels) >= 2 else host
                    w = whois_lookup(reg, tools)
                    enrichment["whois"] = w
                    enrichment["domain_age_days"] = domain_age_days(w.get("creation_date", ""))
            elif host:
                enrichment["resolved_ips"] = [host]
        else:
            enrichment["hash_algorithm"] = ioc_type.upper()
            enrichment["note"] = "File hashes can only be assessed with threat-intelligence sources."

        sources: list[SourceResult] = []
        if ioc_type == "ip" and enrichment.get("private"):
            sources.append(SourceResult("Threat Intel", "not_applicable", 0,
                                        "Private/internal address - not looked up externally"))
        else:
            try:
                sources = asyncio.run(self._gather(self._intel_jobs(ioc_type, value)))
            except RuntimeError:
                sources = [j() for j in self._intel_jobs(ioc_type, value)]
        feeds = getattr(self.c, "feeds", None)
        if feeds is not None and not (ioc_type == "ip" and enrichment.get("private")):
            try:
                if ioc_type == "ip":
                    sources.extend(feeds.check_ip(value))
                elif ioc_type == "domain":
                    sources.extend(feeds.check_domain(value))
                elif ioc_type == "url":
                    sources.extend(feeds.check_url(value))
                else:
                    sources.extend(feeds.check_hash(value))
            except Exception as exc:  # noqa: BLE001
                sources.append(SourceResult("Threat feeds", "error", 0, str(exc)))
        if ioc_type == "ip":
            sources.append(self.intel.geoip(value))

        heur = heuristics(ioc_type, value, enrichment)
        result = self._score(value, ioc_type, enrichment, heur, sources)
        if save:
            try:
                ioc_id = self.c.db.add_ioc(
                    value, ioc_type, result["risk_level"], result["risk_score"], result["verdict"],
                    result["confirmed_malicious"],
                    ", ".join(f"{s['source']}:{s['status']}" for s in result["sources"]),
                    {"enrichment": enrichment, "heuristics": result["heuristics"], "sources": result["sources"]},
                    self.c.user_id)
                result["id"] = ioc_id
                if result["confirmed_malicious"]:
                    self.c.alerts.raise_alert(
                        result["risk_level"], "Malicious IOC",
                        f"{ioc_type.upper()} {value} confirmed malicious: {result['verdict']}", "IOC Analyzer",
                        src_ip=value if ioc_type == "ip" else "", related_table="ioc_analysis", related_id=ioc_id)
            except Exception:  # noqa: BLE001
                log.exception("Could not save IOC result")
        return result

    @staticmethod
    def _score(value, ioc_type, enrichment, heur, sources) -> dict:
        src = [s.as_dict() for s in sources]
        mal = [s for s in sources if s.status == "malicious"]
        sus = [s for s in sources if s.status == "suspicious"]
        checked = [s for s in sources if s.status in ("malicious", "suspicious", "clean", "not_found")]
        intel_score = max([s.score for s in sources] + [0])
        heur_score = min(60, sum(p for p, _ in heur))
        confirmed = bool(mal)
        if mal:
            names = ", ".join(s.source for s in mal)
            level = "Critical" if len(mal) >= 2 or intel_score >= 85 else "High"
            verdict = f"MALICIOUS - confirmed by threat intelligence ({names})"
            score = max(intel_score, 70)
        elif sus:
            level = "Medium"
            verdict = f"SUSPICIOUS - reported by {', '.join(s.source for s in sus)} (not confirmed malicious)"
            score = max(intel_score, 40)
        elif ioc_type == "ip" and enrichment.get("private"):
            level, score = "Info", 0
            verdict = "Internal/private address - external reputation not applicable"
        elif checked:
            if heur_score >= 30:
                level = "Medium"
                verdict = ("No threat-intel reports, but heuristic indicators found (unconfirmed) - "
                           "investigate further")
            else:
                level = "Low"
                verdict = f"No malicious reports in {len(checked)} checked source(s)"
            score = heur_score
        else:
            level = "Unknown" if heur_score < 30 else "Medium"
            verdict = ("UNKNOWN - no threat-intelligence source could be checked "
                       "(feeds not downloaded yet / offline, and no API keys). Heuristic analysis only"
                       + (": suspicious traits found (unconfirmed)." if heur_score >= 30 else "."))
            score = heur_score
        return {"value": value, "type": ioc_type, "valid": True, "risk_level": level, "risk_score": int(score),
                "verdict": verdict, "confirmed_malicious": confirmed, "enrichment": enrichment,
                "heuristics": [{"points": p, "reason": r} for p, r in heur], "sources": src}
