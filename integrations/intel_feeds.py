"""
Free, keyless threat-intelligence feeds.

These public blocklists let the IOC Analyzer and the traffic analyzer
CONFIRM malicious indicators without any API key. Lists are downloaded to
database/feeds/ and refreshed every 12 hours in the background.

  Feodo Tracker (abuse.ch)  - botnet C2 server IPs              -> malicious
  FireHOL Level 1           - aggregated attack/abuse IP ranges -> malicious
  Tor exit nodes            - anonymised traffic source         -> suspicious
  URLhaus (malware-filter)  - hosts/URLs serving malware        -> malicious
  OpenPhish community feed  - active phishing URLs              -> malicious
  IPsum                     - IPs on many public blocklists     -> malicious (>=3 lists)
  Shodan InternetDB (live)  - per-IP ports / CVEs / tags        -> malicious only for c2/malware tags

A failed download never produces a "clean" verdict: the source reports
"error" and the verdict stays based on whatever was actually checked.
"""
from __future__ import annotations

import ipaddress
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

from core.config import DATABASE_DIR
from core.logger import get_logger
from integrations.threat_intel import SourceResult

log = get_logger("feeds")

FEEDS_DIR = DATABASE_DIR / "feeds"
MAX_AGE = 12 * 3600
UA = {"User-Agent": "MiniSOC/1.0 (academic SOC project)"}

FEEDS: dict[str, dict] = {
    "feodo": {"name": "Feodo Tracker", "kind": "ip", "verdict": "malicious", "score": 90,
              "urls": ["https://feodotracker.abuse.ch/downloads/ipblocklist.txt"],
              "desc": "Botnet command-and-control server (abuse.ch Feodo Tracker)"},
    "firehol": {"name": "FireHOL Level1", "kind": "cidr", "verdict": "malicious", "score": 75,
                "urls": ["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset"],
                "desc": "Listed in the FireHOL Level 1 attack/abuse blocklist"},
    "ipsum": {"name": "IPsum", "kind": "ipcount", "verdict": "malicious", "score": 70,
              "urls": ["https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt"],
              "desc": "Reported by multiple public IP blocklists (IPsum aggregate)"},
    "tor": {"name": "Tor exit list", "kind": "ip", "verdict": "suspicious", "score": 35,
            "urls": ["https://check.torproject.org/torbulkexitlist",
                     "https://raw.githubusercontent.com/SecOps-Institute/Tor-IP-Addresses/master/tor-exit-nodes.lst"],
            "desc": "Tor exit node (traffic is anonymised - not malicious by itself)"},
    "urlhaus": {"name": "URLhaus", "kind": "hostlist", "verdict": "malicious", "score": 90,
                "urls": ["https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-online.txt",
                         "https://curbengh.github.io/malware-filter/urlhaus-filter-online.txt"],
                "desc": "Host/URL currently distributing malware (abuse.ch URLhaus data)"},
    "openphish": {"name": "OpenPhish", "kind": "url", "verdict": "malicious", "score": 85,
                  "urls": ["https://openphish.com/feed.txt"], "desc": "Active phishing URL (OpenPhish community feed)"},
}


def _parse(kind: str, text: str):
    items = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", ";", "!"))]
    if kind == "ipcount":
        out = {}
        for it in items:
            parts = it.split()
            if len(parts) >= 2 and parts[1].isdigit():
                out[parts[0]] = int(parts[1])
        return out
    if kind == "hostlist":
        out = set()
        for it in items:
            e = it.split()[0]
            if e.startswith("||"):
                e = e[2:]
            e = e.split("^")[0].split("$")[0].lower().rstrip("/")
            if e:
                out.add(e)
        return out
    if kind == "cidr":
        nets = []
        for it in items:
            try:
                nets.append(ipaddress.ip_network(it.split()[0], strict=False))
            except ValueError:
                continue
        return nets
    if kind == "ip":
        return {it.split()[0] for it in items}
    if kind == "url":
        return {it.split()[0] for it in items if it.startswith(("http://", "https://"))}
    return {it.split()[0].lower() for it in items if len(it.split()[0]) == 64}


class IntelFeeds:
    def __init__(self, feeds_dir: Path = FEEDS_DIR, fetcher=None):
        self.dir = Path(feeds_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._data: dict[str, object] = {}
        self._loaded_mtime: dict[str, float] = {}
        self._errors: dict[str, str] = {}
        self._lock = threading.Lock()
        self._fetch = fetcher or self._http_get

    # ------------------------------------------------------------ fetching
    @staticmethod
    def _http_get(url: str) -> str:
        import requests
        r = requests.get(url, headers=UA, timeout=40)
        r.raise_for_status()
        return r.text

    def _path(self, key: str) -> Path:
        return self.dir / f"{key}.txt"

    def update(self, force: bool = False, log_fn=None) -> dict:
        """Download stale feeds. Returns {key: 'updated'|'fresh'|'error: ...'}."""
        out = {}
        for key, f in FEEDS.items():
            p = self._path(key)
            if not force and p.exists() and time.time() - p.stat().st_mtime < MAX_AGE:
                out[key] = "fresh"
                continue
            try:
                text, last_exc = "", None
                for url in f["urls"]:
                    try:
                        text = self._fetch(url)
                        if not text.strip() or "<html" in text[:300].lower():
                            raise ValueError(f"unexpected response from {url}")
                        break
                    except Exception as exc:  # noqa: BLE001 - try the next mirror
                        last_exc, text = exc, ""
                if not text:
                    raise last_exc or ValueError("no data")
                tmp = p.with_suffix(".tmp")
                tmp.write_text(text, encoding="utf-8")
                tmp.replace(p)
                self._errors.pop(key, None)
                out[key] = "updated"
            except Exception as exc:  # noqa: BLE001
                self._errors[key] = f"{exc.__class__.__name__}: {str(exc)[:120]}"
                out[key] = "error: " + self._errors[key]
            if log_fn:
                log_fn(f"    {f['name']}: {out[key]}")
        log.info("Feed update: %s", out)
        return out

    def _get(self, key: str):
        p = self._path(key)
        if not p.exists():
            return None
        mtime = p.stat().st_mtime
        with self._lock:
            if self._loaded_mtime.get(key) != mtime:
                try:
                    self._data[key] = _parse(FEEDS[key]["kind"], p.read_text(encoding="utf-8", errors="replace"))
                    self._loaded_mtime[key] = mtime
                except OSError as exc:
                    self._errors[key] = str(exc)
                    return None
            return self._data.get(key)

    def status(self) -> list[dict]:
        rows = []
        for key, f in FEEDS.items():
            p = self._path(key)
            data = self._get(key)
            rows.append({"key": key, "name": f["name"], "type": f["kind"],
                         "entries": len(data) if data is not None else 0,
                         "updated": time.strftime("%Y-%m-%d %H:%M", time.localtime(p.stat().st_mtime))
                         if p.exists() else "never", "error": self._errors.get(key, "")})
        return rows

    # ------------------------------------------------------------- lookups
    def _result(self, key: str, hit: bool, detail_hit: str = "") -> SourceResult:
        f = FEEDS[key]
        data = self._get(key)
        if data is None:
            err = self._errors.get(key, "feed not downloaded yet")
            return SourceResult(f["name"], "error", 0, f"Feed unavailable ({err})")
        if hit:
            return SourceResult(f["name"], f["verdict"], f["score"], detail_hit or f["desc"], f["urls"][0])
        return SourceResult(f["name"], "not_found", 0, f"Not listed ({len(data)} entries checked)")

    def check_ip(self, ip: str) -> list[SourceResult]:
        res = []
        feodo = self._get("feodo")
        res.append(self._result("feodo", bool(feodo) and ip in feodo))
        nets = self._get("firehol")
        hit_net = None
        if nets:
            try:
                addr = ipaddress.ip_address(ip)
                hit_net = next((n for n in nets if addr.version == n.version and addr in n), None)
            except ValueError:
                pass
        res.append(self._result("firehol", hit_net is not None,
                                f"{FEEDS['firehol']['desc']} (range {hit_net})" if hit_net else ""))
        ipsum = self._get("ipsum")
        if ipsum is None:
            res.append(self._result("ipsum", False))
        else:
            n = ipsum.get(ip, 0)
            if n >= 3:
                res.append(self._result("ipsum", True, f"Flagged by {n} public IP blocklists (IPsum)"))
            elif n:
                f = FEEDS["ipsum"]
                res.append(SourceResult(f["name"], "suspicious", 30, f"Flagged by {n} public IP blocklist(s) (IPsum)",
                                        f["urls"][0]))
            else:
                res.append(self._result("ipsum", False))
        tor = self._get("tor")
        res.append(self._result("tor", bool(tor) and ip in tor))
        return res

    def _url_hosts(self, key: str) -> set[str]:
        data = self._get(key) or set()
        cache_key = f"_hosts_{key}"
        if self._data.get(cache_key + "_src") is not data:
            hosts = set()
            for u in data:
                try:
                    hosts.add((urlparse(u).hostname or "").lower())
                except ValueError:
                    continue
            self._data[cache_key] = hosts
            self._data[cache_key + "_src"] = data
        return self._data[cache_key]  # type: ignore[return-value]

    def _hostlist_hit(self, host: str, path: str = "") -> bool:
        data = self._get("urlhaus") or set()
        if host in data:
            return True
        return bool(path) and f"{host}{path}".rstrip("/").lower() in data

    def check_url(self, url: str) -> list[SourceResult]:
        res = []
        p = urlparse(url)
        host = (p.hostname or "").lower()
        data = self._get("urlhaus")
        if data is None:
            res.append(self._result("urlhaus", False))
        elif self._hostlist_hit(host, p.path):
            res.append(self._result("urlhaus", True))
        elif any(e.startswith(host + "/") for e in data):
            f = FEEDS["urlhaus"]
            res.append(SourceResult(f["name"], "suspicious", 45,
                                    f"Exact URL not listed, but host {host} serves other listed malware URLs",
                                    f["urls"][0]))
        else:
            res.append(self._result("urlhaus", False))
        for key in ("openphish",):
            data = self._get(key)
            if data is None:
                res.append(self._result(key, False))
                continue
            if url in data or url.rstrip("/") in data:
                res.append(self._result(key, True))
            elif host and host in self._url_hosts(key):
                f = FEEDS[key]
                res.append(SourceResult(f["name"], "suspicious", 45,
                                        f"Exact URL not listed, but host {host} serves other listed URLs",
                                        f["urls"][0]))
            else:
                res.append(self._result(key, False))
        return res

    def check_domain(self, domain: str) -> list[SourceResult]:
        res = []
        data = self._get("urlhaus")
        if data is None:
            res.append(self._result("urlhaus", False))
        else:
            n = sum(1 for e in data if e == domain or e.startswith(domain + "/"))
            res.append(self._result("urlhaus", True, f"{FEEDS['urlhaus']['desc']} - {n} listed entr(y/ies)")
                       if n else self._result("urlhaus", False))
        for key in ("openphish",):
            data = self._get(key)
            if data is None:
                res.append(self._result(key, False))
                continue
            hosts = self._url_hosts(key)
            if domain in hosts:
                n = sum(1 for u in data if (urlparse(u).hostname or "").lower() == domain)
                res.append(self._result(key, True, f"{FEEDS[key]['desc']} - {n} listed URL(s) on this domain"))
            else:
                res.append(self._result(key, False))
        return res

    def check_hash(self, h: str) -> list[SourceResult]:
        return [SourceResult("MalwareBazaar", "not_configured", 0,
                             "abuse.ch no longer offers keyless hash downloads - add a free abuse.ch Auth-Key in "
                             "Settings > API Keys to check hashes against MalwareBazaar")]

    def ip_watchlist(self) -> set[str]:
        ips = set(self._get("feodo") or set())
        ips |= {ip for ip, n in (self._get("ipsum") or {}).items() if n >= 5}
        return ips


def shodan_internetdb(ip: str) -> SourceResult:
    """Free, keyless per-IP lookup (open ports, CVEs, tags)."""
    try:
        import requests
        r = requests.get(f"https://internetdb.shodan.io/{ip}", headers=UA, timeout=15)
    except Exception as exc:  # noqa: BLE001
        return SourceResult("Shodan InternetDB", "error", 0, f"Lookup failed: {exc.__class__.__name__}")
    if r.status_code == 404:
        return SourceResult("Shodan InternetDB", "not_found", 0, "No Shodan data for this IP")
    if r.status_code != 200:
        return SourceResult("Shodan InternetDB", "error", 0, f"HTTP {r.status_code}")
    d = r.json()
    tags = [t.lower() for t in d.get("tags", [])]
    ports, vulns = d.get("ports", []), d.get("vulns", [])
    detail = (f"Open ports: {', '.join(map(str, ports[:15])) or 'none'}; tags: {', '.join(tags) or 'none'}; "
              f"known CVEs: {len(vulns)}" + (f" ({', '.join(vulns[:5])})" if vulns else "")
              + (f"; hostnames: {', '.join(d.get('hostnames', [])[:3])}" if d.get("hostnames") else ""))
    link = f"https://www.shodan.io/host/{ip}"
    if {"c2", "malware", "compromised"} & set(tags):
        return SourceResult("Shodan InternetDB", "malicious", 80, detail, link)
    if {"scanner", "tor", "honeypot"} & set(tags):
        return SourceResult("Shodan InternetDB", "suspicious", 35, detail, link)
    return SourceResult("Shodan InternetDB", "clean", 0, detail, link)
