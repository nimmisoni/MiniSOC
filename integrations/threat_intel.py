"""
External threat-intelligence lookups.

Every lookup returns a SourceResult with an explicit status:
  malicious | suspicious | clean | not_found | not_configured | error | not_applicable

MiniSOC NEVER fabricates intelligence: if an API key is not configured or the
service cannot be reached, the status says so and the IOC is not marked as
malicious.

Supported services (all have free tiers; keys are entered in Settings):
  * VirusTotal v3            - IP, domain, URL, file hash
  * AbuseIPDB v2             - IP reputation
  * AlienVault OTX           - IP, domain, URL, hash pulses
  * abuse.ch URLhaus / MalwareBazaar (Auth-Key) - URL, domain, hash
  * MaxMind GeoLite2 (local .mmdb file, optional) - IP geolocation
"""
from __future__ import annotations

import base64
from dataclasses import asdict, dataclass

from core.logger import get_logger

log = get_logger("threatintel")

try:
    import requests
    HAVE_REQUESTS = True
except ImportError:  # pragma: no cover
    HAVE_REQUESTS = False

TIMEOUT = 15
UA = {"User-Agent": "MiniSOC/1.0 (academic SOC project)"}


@dataclass
class SourceResult:
    source: str
    status: str
    score: int = 0          # 0-100 maliciousness contribution
    detail: str = ""
    link: str = ""

    def as_dict(self) -> dict:
        return asdict(self)


def _err(source: str, exc: Exception) -> SourceResult:
    return SourceResult(source, "error", 0, f"Lookup failed: {exc.__class__.__name__}: {str(exc)[:150]}")


class ThreatIntel:
    def __init__(self, settings_getter):
        self.get = settings_getter

    def configured_sources(self) -> dict[str, bool]:
        return {"VirusTotal": bool(self.get("api_virustotal")), "AbuseIPDB": bool(self.get("api_abuseipdb")),
                "AlienVault OTX": bool(self.get("api_otx")), "abuse.ch": bool(self.get("api_abusech")),
                "GeoIP": bool(self.get("geoip_db_path"))}

    # ----------------------------------------------------------- VirusTotal
    def virustotal(self, ioc_type: str, value: str) -> SourceResult:
        key = self.get("api_virustotal")
        if not key:
            return SourceResult("VirusTotal", "not_configured", detail="API key not set (Settings > API Keys)")
        if not HAVE_REQUESTS:
            return SourceResult("VirusTotal", "error", detail="requests library missing")
        if ioc_type == "ip":
            path, gui = f"ip_addresses/{value}", f"https://www.virustotal.com/gui/ip-address/{value}"
        elif ioc_type == "domain":
            path, gui = f"domains/{value}", f"https://www.virustotal.com/gui/domain/{value}"
        elif ioc_type == "url":
            uid = base64.urlsafe_b64encode(value.encode()).decode().strip("=")
            path, gui = f"urls/{uid}", f"https://www.virustotal.com/gui/url/{uid}"
        else:
            path, gui = f"files/{value}", f"https://www.virustotal.com/gui/file/{value}"
        try:
            r = requests.get(f"https://www.virustotal.com/api/v3/{path}", headers={"x-apikey": key, **UA},
                             timeout=TIMEOUT)
        except Exception as exc:  # noqa: BLE001
            return _err("VirusTotal", exc)
        if r.status_code == 404:
            return SourceResult("VirusTotal", "not_found", detail="No VirusTotal record for this indicator", link=gui)
        if r.status_code == 401:
            return SourceResult("VirusTotal", "error", detail="Invalid API key")
        if r.status_code == 429:
            return SourceResult("VirusTotal", "error", detail="Rate limit exceeded (free tier: 4 requests/min)")
        if r.status_code != 200:
            return SourceResult("VirusTotal", "error", detail=f"HTTP {r.status_code}")
        attrs = r.json().get("data", {}).get("attributes", {})
        st = attrs.get("last_analysis_stats", {}) or {}
        mal, sus = int(st.get("malicious", 0)), int(st.get("suspicious", 0))
        total = sum(int(v) for v in st.values()) or 1
        extra = []
        if attrs.get("reputation") is not None:
            extra.append(f"reputation {attrs['reputation']}")
        if attrs.get("country"):
            extra.append(f"country {attrs['country']}")
        if attrs.get("as_owner"):
            extra.append(f"AS {attrs['as_owner']}")
        if attrs.get("meaningful_name"):
            extra.append(f"name {attrs['meaningful_name']}")
        if attrs.get("type_description"):
            extra.append(attrs["type_description"])
        detail = f"{mal} malicious / {sus} suspicious of {total} engines" + (f" ({', '.join(extra)})" if extra else "")
        if mal >= 3:
            return SourceResult("VirusTotal", "malicious", min(100, 40 + mal * 5), detail, gui)
        if mal >= 1 or sus >= 2:
            return SourceResult("VirusTotal", "suspicious", 30 + mal * 10, detail, gui)
        return SourceResult("VirusTotal", "clean", 0, detail, gui)

    # ------------------------------------------------------------ AbuseIPDB
    def abuseipdb(self, ip: str) -> SourceResult:
        key = self.get("api_abuseipdb")
        if not key:
            return SourceResult("AbuseIPDB", "not_configured", detail="API key not set (Settings > API Keys)")
        try:
            r = requests.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                             headers={"Key": key, "Accept": "application/json", **UA}, timeout=TIMEOUT)
        except Exception as exc:  # noqa: BLE001
            return _err("AbuseIPDB", exc)
        if r.status_code != 200:
            return SourceResult("AbuseIPDB", "error", detail=f"HTTP {r.status_code}: {r.text[:120]}")
        d = r.json().get("data", {})
        score = int(d.get("abuseConfidenceScore", 0))
        detail = (f"Abuse confidence {score}%, {d.get('totalReports', 0)} reports, ISP {d.get('isp', '?')}, "
                  f"country {d.get('countryCode', '?')}, usage {d.get('usageType', '?')}")
        link = f"https://www.abuseipdb.com/check/{ip}"
        if score >= 75:
            return SourceResult("AbuseIPDB", "malicious", score, detail, link)
        if score >= 25:
            return SourceResult("AbuseIPDB", "suspicious", score, detail, link)
        return SourceResult("AbuseIPDB", "clean", 0, detail, link)

    # ----------------------------------------------------------------- OTX
    def otx(self, ioc_type: str, value: str) -> SourceResult:
        key = self.get("api_otx")
        if not key:
            return SourceResult("AlienVault OTX", "not_configured", detail="API key not set (Settings > API Keys)")
        section = {"ip": "IPv4", "domain": "domain", "url": "url", "md5": "file", "sha1": "file",
                   "sha256": "file"}[ioc_type]
        if ioc_type == "ip" and ":" in value:
            section = "IPv6"
        try:
            r = requests.get(f"https://otx.alienvault.com/api/v1/indicators/{section}/{value}/general",
                             headers={"X-OTX-API-KEY": key, **UA}, timeout=TIMEOUT)
        except Exception as exc:  # noqa: BLE001
            return _err("AlienVault OTX", exc)
        if r.status_code == 404:
            return SourceResult("AlienVault OTX", "not_found", detail="Indicator not found in OTX")
        if r.status_code != 200:
            return SourceResult("AlienVault OTX", "error", detail=f"HTTP {r.status_code}")
        pulses = r.json().get("pulse_info", {}) or {}
        count = int(pulses.get("count", 0))
        names = [p.get("name", "") for p in (pulses.get("pulses") or [])[:3]]
        detail = f"Referenced in {count} OTX pulse(s)" + (f": {'; '.join(names)}" if names else "")
        link = f"https://otx.alienvault.com/indicator/{section.lower()}/{value}"
        if count >= 3:
            return SourceResult("AlienVault OTX", "malicious", min(90, 40 + count * 5), detail, link)
        if count >= 1:
            return SourceResult("AlienVault OTX", "suspicious", 30, detail, link)
        return SourceResult("AlienVault OTX", "clean", 0, detail, link)

    # -------------------------------------------------------------- abuse.ch
    def urlhaus(self, ioc_type: str, value: str) -> SourceResult:
        key = self.get("api_abusech")
        if not key:
            return SourceResult("URLhaus", "not_configured", detail="abuse.ch Auth-Key not set")
        if ioc_type == "url":
            endpoint, data = "url/", {"url": value}
        else:
            endpoint, data = "host/", {"host": value}
        try:
            r = requests.post(f"https://urlhaus-api.abuse.ch/v1/{endpoint}", data=data,
                              headers={"Auth-Key": key, **UA}, timeout=TIMEOUT)
            d = r.json()
        except Exception as exc:  # noqa: BLE001
            return _err("URLhaus", exc)
        status = d.get("query_status")
        if status in ("no_results", "invalid_url", "invalid_host"):
            return SourceResult("URLhaus", "not_found", detail="Not listed in URLhaus")
        if status != "ok":
            return SourceResult("URLhaus", "error", detail=f"query_status={status}")
        if ioc_type == "url":
            detail = f"URL status {d.get('url_status')}, threat {d.get('threat')}, tags {d.get('tags')}"
            return SourceResult("URLhaus", "malicious", 85, detail, d.get("urlhaus_reference", ""))
        count = len(d.get("urls", []) or [])
        return SourceResult("URLhaus", "malicious" if count else "clean", 80 if count else 0,
                            f"{count} malware URL(s) hosted on this host", d.get("urlhaus_reference", ""))

    def malwarebazaar(self, value: str) -> SourceResult:
        key = self.get("api_abusech")
        if not key:
            return SourceResult("MalwareBazaar", "not_configured", detail="abuse.ch Auth-Key not set")
        try:
            r = requests.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value},
                              headers={"Auth-Key": key, **UA}, timeout=TIMEOUT)
            d = r.json()
        except Exception as exc:  # noqa: BLE001
            return _err("MalwareBazaar", exc)
        status = d.get("query_status")
        if status in ("hash_not_found", "no_results"):
            return SourceResult("MalwareBazaar", "not_found", detail="Hash not in MalwareBazaar")
        if status != "ok":
            return SourceResult("MalwareBazaar", "error", detail=f"query_status={status}")
        info = (d.get("data") or [{}])[0]
        detail = (f"Signature {info.get('signature')}, file {info.get('file_name')}, type {info.get('file_type')},"
                  f" first seen {info.get('first_seen')}, tags {info.get('tags')}")
        return SourceResult("MalwareBazaar", "malicious", 95, detail,
                            f"https://bazaar.abuse.ch/sample/{info.get('sha256_hash', value)}/")

    # ---------------------------------------------------------------- GeoIP
    def geoip(self, ip: str) -> SourceResult:
        path = self.get("geoip_db_path")
        if not path:
            return SourceResult("GeoIP", "not_configured", detail="GeoLite2 database path not set (optional)")
        try:
            import geoip2.database  # type: ignore
        except ImportError:
            return SourceResult("GeoIP", "error", detail="geoip2 library not installed (pip install geoip2)")
        try:
            with geoip2.database.Reader(path) as reader:
                try:
                    c = reader.city(ip)
                    detail = f"{c.city.name or '?'}, {c.country.name or '?'} ({c.location.latitude}, " \
                             f"{c.location.longitude})"
                except Exception:  # noqa: BLE001 - Country-only database
                    c = reader.country(ip)
                    detail = f"{c.country.name or '?'}"
            return SourceResult("GeoIP", "not_applicable", 0, detail)
        except Exception as exc:  # noqa: BLE001
            return _err("GeoIP", exc)
