"""
WHOIS and DNS utilities with layered fallbacks.

DNS:   dnspython  ->  dig CLI  ->  Python socket (A/AAAA only)
WHOIS: python-whois  ->  whois CLI  ->  RDAP over HTTPS (rdap.org)
"""
from __future__ import annotations

import re
import socket
from datetime import datetime

from core.logger import get_logger
from core.tool_manager import ToolManager
from core.validators import is_ip

log = get_logger("whois_dns")

try:
    import dns.resolver  # type: ignore
    import dns.reversename  # type: ignore
    HAVE_DNSPYTHON = True
except ImportError:
    HAVE_DNSPYTHON = False

try:
    import whois as pywhois  # type: ignore
    HAVE_PYWHOIS = hasattr(pywhois, "whois")
except ImportError:
    HAVE_PYWHOIS = False

RECORD_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA"]


# ------------------------------------------------------------------- DNS
def dns_lookup(domain: str, tools: ToolManager | None = None, record_types=RECORD_TYPES,
               timeout: float = 5.0) -> dict:
    result: dict = {"engine": "", "records": {}, "errors": {}}
    if HAVE_DNSPYTHON:
        result["engine"] = "dnspython"
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        for rt in record_types:
            try:
                ans = resolver.resolve(domain, rt)
                result["records"][rt] = sorted({a.to_text().strip('"') for a in ans})
            except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN) as exc:
                if isinstance(exc, dns.resolver.NXDOMAIN):
                    result["errors"]["NXDOMAIN"] = "Domain does not exist"
                    break
            except Exception as exc:  # noqa: BLE001
                result["errors"][rt] = exc.__class__.__name__
        return result
    if tools is not None and tools.is_available("dig"):
        result["engine"] = "dig"
        for rt in record_types:
            try:
                res = tools.run("dig", ["+short", "+time=3", "+tries=1", rt, domain], timeout=15)
                vals = [v.strip().strip('"') for v in res.stdout.splitlines()
                        if v.strip() and not v.startswith(";")]
                if vals:
                    result["records"][rt] = sorted(set(vals))
            except Exception as exc:  # noqa: BLE001
                result["errors"][rt] = str(exc)
        return result
    result["engine"] = "socket"
    try:
        infos = socket.getaddrinfo(domain, None)
        a = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET})
        aaaa = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET6})
        if a:
            result["records"]["A"] = a
        if aaaa:
            result["records"]["AAAA"] = aaaa
    except socket.gaierror as exc:
        result["errors"]["resolve"] = str(exc)
    result["errors"]["note"] = "Install dnspython or dig for MX/NS/TXT records"
    return result


def reverse_dns(ip: str, timeout: float = 4.0) -> str:
    if HAVE_DNSPYTHON:
        try:
            r = dns.resolver.Resolver()
            r.lifetime = timeout
            ans = r.resolve(dns.reversename.from_address(ip), "PTR")
            return str(ans[0]).rstrip(".")
        except Exception:  # noqa: BLE001
            return ""
    old = socket.getdefaulttimeout()
    socket.setdefaulttimeout(timeout)
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror, OSError):
        return ""
    finally:
        socket.setdefaulttimeout(old)


def resolve_host(name: str) -> list[str]:
    try:
        return sorted({i[4][0] for i in socket.getaddrinfo(name, None)})
    except socket.gaierror:
        return []


# ----------------------------------------------------------------- WHOIS
_WHOIS_FIELDS = {
    "registrar": [r"Registrar:\s*(.+)", r"registrar:\s*(.+)"],
    "creation_date": [r"Creation Date:\s*(.+)", r"created:\s*(.+)", r"Registered on:\s*(.+)",
                      r"RegDate:\s*(.+)"],
    "expiration_date": [r"Registry Expiry Date:\s*(.+)", r"Expiration Date:\s*(.+)", r"expires:\s*(.+)",
                        r"Expiry date:\s*(.+)"],
    "updated_date": [r"Updated Date:\s*(.+)", r"last-modified:\s*(.+)", r"Updated:\s*(.+)"],
    "org": [r"Registrant Organization:\s*(.+)", r"OrgName:\s*(.+)", r"org-name:\s*(.+)", r"Organization:\s*(.+)",
            r"descr:\s*(.+)"],
    "country": [r"Registrant Country:\s*(.+)", r"Country:\s*(.+)", r"country:\s*(.+)"],
    "netrange": [r"NetRange:\s*(.+)", r"inetnum:\s*(.+)", r"CIDR:\s*(.+)"],
    "netname": [r"NetName:\s*(.+)", r"netname:\s*(.+)"],
    "asn": [r"OriginAS:\s*(.+)", r"origin:\s*(.+)"],
    "abuse_email": [r"OrgAbuseEmail:\s*(.+)", r"abuse-mailbox:\s*(.+)", r"Registrar Abuse Contact Email:\s*(.+)"],
}


def parse_whois_text(raw: str) -> dict:
    out: dict = {}
    for key, patterns in _WHOIS_FIELDS.items():
        for pat in patterns:
            m = re.search(pat, raw, re.I)
            if m and m.group(1).strip():
                out[key] = m.group(1).strip()
                break
    ns = re.findall(r"Name Server:\s*(\S+)", raw, re.I) or re.findall(r"nserver:\s*(\S+)", raw, re.I)
    if ns:
        out["name_servers"] = sorted({n.lower().rstrip(".") for n in ns})
    emails = set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.-]+", raw))
    if emails:
        out["emails"] = sorted(emails)[:10]
    return out


def _fmt_date(v) -> str:
    if isinstance(v, list):
        v = v[0] if v else ""
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d")
    return str(v or "")


def parse_date(text: str) -> datetime | None:
    if not text:
        return None
    text = text.strip()
    candidates = [text, text[:19], text[:10], text.split(" ")[0]]
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%dT%H:%M:%S",
                "%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%d.%m.%Y", "%Y.%m.%d", "%d/%m/%Y"):
        for c in candidates:
            try:
                return datetime.strptime(c.strip(), fmt).replace(tzinfo=None)
            except ValueError:
                continue
    m = re.match(r"(\d{4}-\d{2}-\d{2})", text)
    if m:
        return datetime.strptime(m.group(1), "%Y-%m-%d")
    return None


def domain_age_days(creation: str) -> int | None:
    d = parse_date(creation)
    return (datetime.now() - d).days if d else None


def whois_lookup(target: str, tools: ToolManager | None = None, timeout: int = 30) -> dict:
    """Return normalized WHOIS dict with 'source' and 'raw'."""
    if HAVE_PYWHOIS and not is_ip(target):
        try:
            w = pywhois.whois(target)
            raw = getattr(w, "text", "") or ""
            data = {
                "source": "python-whois", "registrar": str(w.get("registrar") or ""),
                "creation_date": _fmt_date(w.get("creation_date")),
                "expiration_date": _fmt_date(w.get("expiration_date")),
                "updated_date": _fmt_date(w.get("updated_date")),
                "org": str(w.get("org") or ""), "country": str(w.get("country") or ""),
                "name_servers": sorted({str(n).lower() for n in (w.get("name_servers") or [])}),
                "emails": w.get("emails") if isinstance(w.get("emails"), list) else
                [w.get("emails")] if w.get("emails") else [],
                "raw": raw[:20000],
            }
            if data["registrar"] or data["creation_date"]:
                return data
        except Exception as exc:  # noqa: BLE001
            log.info("python-whois failed for %s: %s", target, exc)
    if tools is not None and tools.is_available("whois"):
        try:
            if target.startswith("-"):
                raise ValueError("invalid target")
            res = tools.run("whois", [target], timeout=timeout)
            raw = res.stdout
            if raw.strip():
                return {"source": "whois CLI", **parse_whois_text(raw), "raw": raw[:20000]}
        except Exception as exc:  # noqa: BLE001
            log.info("whois CLI failed: %s", exc)
    return rdap_lookup(target, timeout=timeout)


def rdap_lookup(target: str, timeout: int = 20) -> dict:
    try:
        import requests
    except ImportError:
        return {"source": "none", "error": "No WHOIS backend available"}
    kind = "ip" if is_ip(target) else "domain"
    url = f"https://rdap.org/{kind}/{target}"
    try:
        r = requests.get(url, timeout=timeout, headers={"Accept": "application/rdap+json"})
        if r.status_code != 200:
            return {"source": "RDAP", "error": f"RDAP HTTP {r.status_code}"}
        d = r.json()
    except Exception as exc:  # noqa: BLE001
        return {"source": "RDAP", "error": f"RDAP lookup failed: {exc.__class__.__name__}"}
    out = {"source": "RDAP (rdap.org)", "raw": str(d)[:20000]}
    for ev in d.get("events", []):
        act = ev.get("eventAction")
        if act == "registration":
            out["creation_date"] = ev.get("eventDate", "")[:10]
        elif act == "expiration":
            out["expiration_date"] = ev.get("eventDate", "")[:10]
        elif act == "last changed":
            out["updated_date"] = ev.get("eventDate", "")[:10]
    for ent in d.get("entities", []):
        roles = ent.get("roles", [])
        vcard = ent.get("vcardArray", [None, []])[1] if ent.get("vcardArray") else []
        name = next((v[3] for v in vcard if v and v[0] == "fn"), "")
        if "registrar" in roles and name:
            out["registrar"] = name
        if "registrant" in roles and name:
            out["org"] = name
        if "abuse" in roles:
            email = next((v[3] for v in vcard if v and v[0] == "email"), "")
            if email:
                out["abuse_email"] = email
    if d.get("nameservers"):
        out["name_servers"] = sorted({n.get("ldhName", "").lower() for n in d["nameservers"]})
    if kind == "ip":
        out["netname"] = d.get("name", "")
        out["country"] = d.get("country", "")
        if d.get("startAddress"):
            out["netrange"] = f"{d.get('startAddress')} - {d.get('endAddress')}"
    return out


# ------------------------------------------------------------- crt.sh
def crtsh_subdomains(domain: str, timeout: int = 30) -> dict:
    """Passive subdomain discovery from public Certificate Transparency logs."""
    try:
        import requests
        r = requests.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=timeout,
                         headers={"User-Agent": "MiniSOC/1.0"})
        if r.status_code != 200:
            return {"subdomains": [], "error": f"crt.sh HTTP {r.status_code}"}
        names = set()
        for row in r.json():
            for n in str(row.get("name_value", "")).splitlines():
                n = n.strip().lower().lstrip("*.")
                if n.endswith(domain):
                    names.add(n)
        return {"subdomains": sorted(names)}
    except Exception as exc:  # noqa: BLE001
        return {"subdomains": [], "error": f"crt.sh lookup failed: {exc.__class__.__name__}: {str(exc)[:120]}"}


def hackertarget_hosts(domain: str, timeout: int = 30) -> dict:
    """Passive host search (free HackerTarget API, no key, small daily quota)."""
    try:
        import requests
        r = requests.get("https://api.hackertarget.com/hostsearch/", params={"q": domain}, timeout=timeout,
                         headers={"User-Agent": "MiniSOC/1.0"})
        text = r.text.strip()
        if r.status_code != 200 or "error" in text.lower()[:60] or "API count exceeded" in text:
            return {"hosts": [], "error": f"HackerTarget: {text[:120] or r.status_code}"}
        hosts = []
        for line in text.splitlines():
            name, _, ip = line.partition(",")
            if name.strip().lower().endswith(domain):
                hosts.append(f"{name.strip().lower()}:{ip.strip()}" if ip.strip() else name.strip().lower())
        return {"hosts": sorted(set(hosts))}
    except Exception as exc:  # noqa: BLE001
        return {"hosts": [], "error": f"HackerTarget lookup failed: {exc.__class__.__name__}"}
