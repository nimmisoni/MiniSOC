"""
Input validation helpers.

All user input that ends up as an argument to an external tool passes through
one of these functions. Combined with list-based subprocess calls (never
shell=True) this prevents command and argument injection.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse


class ValidationError(ValueError):
    """Raised when user input fails validation."""


_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)(?:[a-zA-Z0-9_](?:[a-zA-Z0-9_-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{1,59})$"
)
_HOSTNAME_RE = re.compile(r"^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)$")
_HASH_TYPES = {32: "md5", 40: "sha1", 64: "sha256"}
_HEX_RE = re.compile(r"^[a-fA-F0-9]+$")
_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$")
_IP_RANGE_RE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")
_BPF_ALLOWED = re.compile(r"^[a-zA-Z0-9 ()!=<>&|.:/\-\[\]]*$")
_SAFE_NAME_RE = re.compile(r"[^A-Za-z0-9._-]+")


def is_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast
    except ValueError:
        return False


def is_cidr(value: str) -> bool:
    if "/" not in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def is_domain(value: str) -> bool:
    return bool(value) and bool(_DOMAIN_RE.match(value.rstrip(".")))


def is_hostname(value: str) -> bool:
    return is_domain(value) or bool(_HOSTNAME_RE.match(value or ""))


def is_url(value: str) -> bool:
    try:
        p = urlparse(value)
    except ValueError:
        return False
    if p.scheme not in ("http", "https") or not p.hostname:
        return False
    return is_hostname(p.hostname) or is_ip(p.hostname)


def hash_type(value: str) -> str | None:
    v = (value or "").strip()
    if _HEX_RE.match(v) and len(v) in _HASH_TYPES:
        return _HASH_TYPES[len(v)]
    return None


def refang(value: str) -> str:
    """Convert defanged IOCs (hxxp://evil[.]com) back to normal form."""
    v = (value or "").strip().strip("'\"<>")
    v = re.sub(r"^hxxp", "http", v, flags=re.I)
    v = v.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".").replace("[dot]", ".")
    v = v.replace("[:]", ":").replace("[://]", "://")
    return v


def detect_ioc_type(value: str) -> str | None:
    """Return one of ip, domain, url, md5, sha1, sha256 or None."""
    v = refang(value)
    if not v:
        return None
    if is_ip(v):
        return "ip"
    h = hash_type(v)
    if h:
        return h
    if is_url(v):
        return "url"
    if is_domain(v.lower()):
        return "domain"
    return None


def validate_scan_target(value: str) -> str:
    """Validate an Nmap-style target: IP, CIDR, IPv4 last-octet range or hostname."""
    v = (value or "").strip()
    if not v:
        raise ValidationError("Target is empty.")
    if v.startswith("-"):
        raise ValidationError("Target may not start with '-'.")
    if is_ip(v):
        return v
    if is_cidr(v):
        net = ipaddress.ip_network(v, strict=False)
        if net.version == 4 and net.prefixlen < 16:
            raise ValidationError("CIDR ranges larger than /16 are not allowed.")
        if net.version == 6 and net.prefixlen < 112:
            raise ValidationError("IPv6 ranges larger than /112 are not allowed.")
        return str(net)
    m = _IP_RANGE_RE.match(v)
    if m:
        a, b = int(m.group(2)), int(m.group(3))
        if not (0 <= a <= 255 and 0 <= b <= 255 and a <= b) or not is_ipv4(m.group(1) + "1"):
            raise ValidationError("Invalid IP range. Example: 192.168.1.1-50")
        return v
    if is_hostname(v):
        return v.lower()
    raise ValidationError("Invalid target. Use an IP, CIDR (e.g. 192.168.1.0/24), range or hostname.")


def validate_ports(value: str) -> str:
    v = (value or "").replace(" ", "")
    if not v:
        return ""
    if not _PORTS_RE.match(v):
        raise ValidationError("Ports must look like 22,80,443 or 1-1024.")
    for part in v.split(","):
        nums = [int(x) for x in part.split("-")]
        if any(n < 1 or n > 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
            raise ValidationError(f"Invalid port specification: {part}")
    return v


def validate_url_target(value: str) -> str:
    v = (value or "").strip()
    if not v:
        raise ValidationError("Target URL is empty.")
    if v.startswith("-"):
        raise ValidationError("Target may not start with '-'.")
    if not re.match(r"^https?://", v, re.I):
        v = "http://" + v
    if any(c in v for c in (" ", "\n", "\t", "`", "$(", ";", "|")):
        raise ValidationError("URL contains forbidden characters.")
    if not is_url(v):
        raise ValidationError("Invalid URL. Example: http://testphp.vulnweb.com")
    return v


def validate_domain(value: str) -> str:
    v = refang(value).lower().strip().rstrip(".")
    if v.startswith(("http://", "https://")):
        v = urlparse(v).hostname or ""
    if not is_domain(v):
        raise ValidationError("Invalid domain name. Example: example.com")
    return v


def validate_bpf(value: str) -> str:
    v = (value or "").strip()
    if len(v) > 300 or not _BPF_ALLOWED.match(v):
        raise ValidationError("Capture filter contains unsupported characters.")
    if v.startswith("-"):
        raise ValidationError("Capture filter may not start with '-'.")
    return v


def validate_positive_int(value, name: str, minimum: int = 0, maximum: int = 10**9) -> int:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        raise ValidationError(f"{name} must be a whole number.") from None
    if n < minimum or n > maximum:
        raise ValidationError(f"{name} must be between {minimum} and {maximum}.")
    return n


def safe_filename(name: str, default: str = "file") -> str:
    cleaned = _SAFE_NAME_RE.sub("_", name or "").strip("._")
    return cleaned[:80] or default


def host_of(target: str) -> str:
    """Extract the host part of a URL/target for scope checks."""
    if re.match(r"^https?://", target or "", re.I):
        return (urlparse(target).hostname or "").lower()
    return (target or "").lower()


def target_in_scope(target: str, scope_lines: list[str]) -> bool:
    """True when target falls within one of the scope entries (IP, CIDR, domain, *.domain)."""
    host = host_of(target)
    if not host:
        return False
    for raw in scope_lines:
        entry = raw.strip().lower()
        if not entry or entry.startswith("#"):
            continue
        try:
            if is_cidr(entry) or is_ip(entry):
                net = ipaddress.ip_network(entry, strict=False)
                if is_ip(host) and ipaddress.ip_address(host) in net:
                    return True
                if is_cidr(host) and ipaddress.ip_network(host, strict=False).subnet_of(net):
                    return True
                m = _IP_RANGE_RE.match(host)
                if m and ipaddress.ip_address(m.group(1) + m.group(2)) in net \
                        and ipaddress.ip_address(m.group(1) + m.group(3)) in net:
                    return True
                continue
        except (ValueError, TypeError):
            continue
        dom = entry[2:] if entry.startswith("*.") else entry
        if host == dom or host.endswith("." + dom):
            return True
    return False
