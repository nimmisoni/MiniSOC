"""
Security tool integration layer.

* Detects whether Kali tools are installed (PATH or custom path from Settings)
* Provides install instructions for missing tools
* Executes tools safely: argument lists only (never shell=True), timeouts,
  cancellation, live stdout streaming and process-group cleanup on exit.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import re
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Callable

from core.config import TOOLS_DIR
from core.logger import get_logger

log = get_logger("tools")

IS_WINDOWS = platform.system() == "Windows"
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\r")

TOOLS: dict[str, dict] = {
    "nmap": {
        "binaries": ["nmap"], "version_args": ["--version"], "module": "Nmap Scanner",
        "description": "Network discovery, port and service scanning",
        "install": {"kali/debian": "sudo apt install -y nmap", "fedora": "sudo dnf install -y nmap",
                    "macos": "brew install nmap", "windows": "https://nmap.org/download.html (add to PATH)"},
    },
    "tshark": {
        "binaries": ["tshark"], "version_args": ["-v"], "module": "Wireshark Analyzer",
        "description": "Wireshark command-line packet capture & dissection",
        "install": {"kali/debian": "sudo apt install -y tshark && sudo usermod -aG wireshark $USER (log out/in)",
                    "fedora": "sudo dnf install -y wireshark-cli", "macos": "brew install wireshark",
                    "windows": "Install Wireshark (includes TShark + Npcap) and add its folder to PATH"},
    },
    "nikto": {
        "binaries": ["nikto", "nikto.pl"], "version_args": ["-Version"], "module": "Vulnerability Scanner",
        "description": "Web server vulnerability assessment",
        "install": {"kali/debian": "sudo apt install -y nikto", "macos": "brew install nikto",
                    "windows": "Use WSL/Kali, or git clone https://github.com/sullo/nikto (needs Perl)"},
    },
    "gobuster": {
        "binaries": ["gobuster"], "version_args": ["--version"], "module": "Vulnerability Scanner",
        "description": "Directory and file enumeration",
        "install": {"kali/debian": "sudo apt install -y gobuster", "macos": "brew install gobuster",
                    "any (Go)": "go install github.com/OJ/gobuster/v3@latest"},
    },
    "whatweb": {
        "binaries": ["whatweb"], "version_args": ["--version"], "module": "Vulnerability Scanner / OSINT",
        "description": "Web technology fingerprinting",
        "install": {"kali/debian": "sudo apt install -y whatweb", "macos": "brew install whatweb",
                    "windows": "Use WSL/Kali (Ruby based)"},
    },
    "nuclei": {
        "binaries": ["nuclei"], "version_args": ["-version"], "module": "Vulnerability Scanner",
        "description": "Template-based vulnerability scanning",
        "install": {"kali/debian": "sudo apt install -y nuclei && nuclei -update-templates",
                    "any (Go)": "go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest",
                    "windows": "Download release zip from github.com/projectdiscovery/nuclei/releases"},
    },
    "theHarvester": {
        "binaries": ["theHarvester", "theharvester"], "version_args": ["-h"], "module": "OSINT",
        "description": "Public email / subdomain / host discovery",
        "install": {"kali/debian": "sudo apt install -y theharvester",
                    "any": "git clone https://github.com/laramies/theHarvester && pip install -r requirements"},
    },
    "whois": {
        "binaries": ["whois"], "version_args": ["--version"], "module": "IOC Analyzer / OSINT",
        "description": "WHOIS registration lookup (fallback: python-whois / RDAP)", "builtin": ("whois", "requests"),
        "install": {"kali/debian": "sudo apt install -y whois", "macos": "preinstalled",
                    "windows": "Sysinternals whois, or rely on the built-in RDAP fallback"},
    },
    "dig": {
        "binaries": ["dig"], "version_args": ["-v"], "module": "IOC Analyzer / OSINT",
        "description": "DNS lookup utility (fallback: dnspython / socket)", "builtin": ("dns",),
        "install": {"kali/debian": "sudo apt install -y dnsutils", "fedora": "sudo dnf install -y bind-utils",
                    "windows": "Use dnspython (pip install dnspython)"},
    },
}

WSL_PREFIX = "wsl:"
_WIN_PATH_RE = re.compile(r"^([A-Za-z]):[\\/](.*)$")


def win_to_wsl_path(arg: str) -> str:
    """C:\\Users\\x\\f.txt -> /mnt/c/Users/x/f.txt (also handles --opt=C:\\path)."""
    if "=" in arg and arg.startswith("-"):
        k, _, v = arg.partition("=")
        return f"{k}={win_to_wsl_path(v)}"
    m = _WIN_PATH_RE.match(arg)
    if not m:
        return arg
    return f"/mnt/{m.group(1).lower()}/" + m.group(2).replace("\\", "/")


def wsl_enabled() -> bool:
    return IS_WINDOWS or os.environ.get("MINISOC_ENABLE_WSL") == "1"


WINDOWS_DIRS = {"nmap": ["Nmap"], "tshark": ["Wireshark"], "nuclei": ["nuclei"], "gobuster": ["gobuster"]}

PYTHON_LIBS = {
    "customtkinter": "Modern GUI widgets (falls back to Tkinter)",
    "scapy": "Live packet sniffing (falls back to psutil connection monitoring)",
    "psutil": "Connections, interfaces and system resources",
    "requests": "Threat-intelligence API calls",
    "pandas": "Report data processing / CSV export",
    "matplotlib": "Dashboard and report charts",
    "reportlab": "PDF report generation",
    "watchdog": "Real-time log file monitoring (falls back to polling)",
    "dns": "dnspython - DNS record lookups (falls back to dig/socket)",
    "whois": "python-whois - WHOIS parsing (falls back to whois CLI/RDAP)",
    "schedule": "Background maintenance jobs (falls back to built-in timer)",
    "geoip2": "Optional IP geolocation with a local GeoLite2 database",
    "nmap": "python-nmap (optional; MiniSOC parses Nmap XML itself)",
}


@dataclass
class ToolInfo:
    name: str
    available: bool
    path: str = ""
    version: str = ""
    description: str = ""
    module: str = ""
    install: dict = field(default_factory=dict)
    builtin: str = ""        # set when a built-in Python library replaces the CLI tool

    @property
    def usable(self) -> bool:
        return self.available or bool(self.builtin)


@dataclass
class ToolResult:
    command: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    cancelled: bool = False
    error: str = ""

    @property
    def ok(self) -> bool:
        return not self.error and not self.timed_out and not self.cancelled and self.returncode == 0

    @property
    def command_str(self) -> str:
        return " ".join(self.command)


class ToolNotAvailable(RuntimeError):
    pass


def is_admin() -> bool:
    """True when running as root (Linux/macOS) or Administrator (Windows)."""
    try:
        if IS_WINDOWS:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:  # noqa: BLE001
        return False


def python_lib_status() -> dict[str, bool]:
    import importlib.util
    return {name: importlib.util.find_spec(name) is not None for name in PYTHON_LIBS}


class ToolManager:
    def __init__(self, db=None):
        self.db = db
        self._status: dict[str, ToolInfo] = {}
        self._procs: set[subprocess.Popen] = set()
        self._lock = threading.Lock()
        self._wsl_cache: dict[str, str] | None = None

    # ------------------------------------------------------------- WSL
    def wsl_distro(self) -> str:
        if self.db is not None:
            try:
                return (self.db.get_setting("wsl_distro", "") or "kali-linux").strip()
            except Exception:  # noqa: BLE001
                pass
        return "kali-linux"

    def _wsl_lookup(self) -> dict[str, str]:
        """One WSL call that locates every Linux-only tool inside the distro (cached)."""
        if self._wsl_cache is not None:
            return self._wsl_cache
        found: dict[str, str] = {}
        wsl = shutil.which("wsl") or shutil.which("wsl.exe")
        opted_in = os.environ.get("MINISOC_ENABLE_WSL") == "1" or (TOOLS_DIR / ".use_wsl").exists()
        if not opted_in and self.db is not None:
            try:
                opted_in = self.db.get_setting("use_wsl_tools", "0") == "1"
            except Exception:  # noqa: BLE001
                opted_in = False
        if wsl and wsl_enabled() and opted_in:
            names = sorted({b for spec in TOOLS.values() for b in spec["binaries"]})
            script = "; ".join(f'p=$(command -v {n}) && echo "{n}=$p"' for n in names) + "; true"
            try:
                cp = subprocess.run([wsl, "-d", self.wsl_distro(), "-u", "root", "--exec", "sh", "-c", script],
                                    capture_output=True, timeout=60, stdin=subprocess.DEVNULL)
                out = cp.stdout.decode("utf-8", "replace").replace("\x00", "")
                for line in out.splitlines():
                    if "=" in line:
                        k, _, v = line.strip().partition("=")
                        if v.startswith("/"):
                            found[k] = v
            except (OSError, subprocess.SubprocessError) as exc:
                log.info("WSL tool lookup failed: %s", exc)
        self._wsl_cache = found
        return found

    def _command(self, path: str, args: list[str]) -> list[str]:
        if path.startswith(WSL_PREFIX):
            linux = path[len(WSL_PREFIX):]
            wsl = shutil.which("wsl") or shutil.which("wsl.exe") or "wsl.exe"
            return [wsl, "-d", self.wsl_distro(), "-u", "root", "--exec", linux, *[win_to_wsl_path(a) for a in args]]
        low = path.lower()
        if low.endswith(".pl"):
            return [self.interpreter("perl"), path, *args]
        if low.endswith(".rb") or (IS_WINDOWS and os.path.basename(low) == "whatweb"):
            return [self.interpreter("ruby"), path, *args]
        return [path, *args]

    # ------------------------------------------------------------ detection
    def _custom_path(self, name: str) -> str:
        if self.db is None:
            return ""
        try:
            return (self.db.get_setting(f"tool_path_{name}", "") or "").strip()
        except Exception:  # noqa: BLE001
            return ""

    @staticmethod
    def _in_tools_dir(name: str) -> str:
        """Look for a tool installed by core/tool_installer.py under MiniSOC/tools/<name>/."""
        base = TOOLS_DIR / name
        if not base.is_dir():
            return ""
        wanted = set()
        for b in TOOLS[name]["binaries"]:
            wanted |= {b.lower(), f"{b.lower()}.exe"}
        best = ""
        for root, dirs, files in os.walk(base):
            depth = len(Path(root).relative_to(base).parts)
            dirs[:] = [d for d in dirs if depth < 5 and d not in ("plugins", "templates", "docs", "Lib", "lib",
                                                                   "__pycache__", "databases")]
            for f in files:
                if f.lower() in wanted:
                    cand = os.path.join(root, f)
                    if cand.lower().endswith(".exe") or not best:
                        best = cand
        return best

    @staticmethod
    def interpreter(kind: str) -> str:
        if kind == "perl":
            cand = TOOLS_DIR / "perl" / "perl" / "bin" / ("perl.exe" if IS_WINDOWS else "perl")
        else:
            cand = TOOLS_DIR / "ruby" / "bin" / ("ruby.exe" if IS_WINDOWS else "ruby")
        if cand.exists():
            return str(cand)
        return shutil.which(kind) or kind

    @staticmethod
    def tool_env() -> dict:
        env = dict(os.environ)
        extra = [TOOLS_DIR / "perl" / "perl" / "bin", TOOLS_DIR / "perl" / "perl" / "site" / "bin",
                 TOOLS_DIR / "perl" / "c" / "bin", TOOLS_DIR / "ruby" / "bin"]
        extra = [str(p) for p in extra if p.is_dir()]
        if extra:
            env["PATH"] = os.pathsep.join(extra + [env.get("PATH", "")])
        return env

    def find_binary(self, name: str) -> str:
        custom = self._custom_path(name)
        if custom and os.path.isfile(custom) and os.access(custom, os.X_OK):
            return custom
        for b in TOOLS[name]["binaries"]:
            p = shutil.which(b)
            if p:
                return p
        local = self._in_tools_dir(name)
        if local:
            return local
        if IS_WINDOWS:
            # Windows installers usually do not add these tools to PATH
            for base in (os.environ.get("ProgramFiles", r"C:\Program Files"),
                         os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")):
                for sub in WINDOWS_DIRS.get(name, []):
                    for b in TOOLS[name]["binaries"]:
                        cand = os.path.join(base, sub, b + ".exe")
                        if os.path.isfile(cand):
                            return cand
        if wsl_enabled():
            # Linux tools installed inside WSL (Kali) - see INSTALL_SECURITY_TOOLS.bat
            wsl_map = self._wsl_lookup()
            for b in TOOLS[name]["binaries"]:
                if b in wsl_map:
                    return WSL_PREFIX + wsl_map[b]
        return ""

    def detect(self, name: str) -> ToolInfo:
        info = self._detect(name, self.find_binary(name))
        if not info.available and wsl_enabled():
            # A native copy that does not run (e.g. blocked by antivirus) -> use the WSL/Kali copy if there is one
            wsl_map = self._wsl_lookup()
            for b in TOOLS[name]["binaries"]:
                if b in wsl_map:
                    alt = self._detect(name, WSL_PREFIX + wsl_map[b])
                    if alt.available:
                        return alt
        return info

    def _detect(self, name: str, path: str) -> ToolInfo:
        spec = TOOLS[name]
        version = ""
        if path:
            try:
                cp = subprocess.run(self._command(path, spec["version_args"]), capture_output=True, text=True,
                                    timeout=30, stdin=subprocess.DEVNULL, encoding="utf-8", errors="replace",
                                    env=self.tool_env(), cwd=os.path.dirname(path) if path.lower().endswith(".pl")
                                    else None)
                text = ANSI_RE.sub("", (cp.stdout or "") + "\n" + (cp.stderr or ""))
                broken = re.search(r"(Can't open perl script|missing dependencies|LoadError|cannot load such file|"
                                   r"ModuleNotFoundError|is not recognized as an internal)", text)
                if broken:
                    log.warning("%s found at %s but does not run: %s", name, path, text.strip()[:300])
                    version = "not working: " + next((ln.strip() for ln in text.splitlines()
                                                      if broken.group(1) in ln), broken.group(1))[:150]
                    path = ""
                else:
                    version = self._extract_version(text)
            except (OSError, subprocess.SubprocessError) as exc:
                version = f"(version check failed: {exc.__class__.__name__})"
        builtin = ""
        if not path and spec.get("builtin"):
            import importlib.util
            mods = [m for m in spec["builtin"] if importlib.util.find_spec(m) is not None]
            if mods:
                builtin = "built-in Python (" + ", ".join({"dns": "dnspython", "whois": "python-whois",
                                                           "requests": "RDAP"}.get(m, m) for m in mods) + ")"
        info = ToolInfo(name=name, available=bool(path), path=path, version=version,
                        description=spec["description"], module=spec["module"], install=spec["install"],
                        builtin=builtin)
        with self._lock:
            self._status[name] = info
        return info

    @staticmethod
    def _extract_version(text: str) -> str:
        m = re.search(r"(\d+\.\d+(?:\.\d+)*(?:[-.][\w]+)?)", text)
        return m.group(1) if m else (text.strip().splitlines() or [""])[0][:60]

    def detect_all(self) -> dict[str, ToolInfo]:
        self._wsl_cache = None
        for name in TOOLS:
            try:
                self.detect(name)
            except Exception:  # noqa: BLE001
                log.exception("Detection failed for %s", name)
        log.info("Tool detection: %s", {n: i.available for n, i in self._status.items()})
        return self.status()

    def status(self) -> dict[str, ToolInfo]:
        with self._lock:
            if not self._status:
                pass
            return dict(self._status)

    def info(self, name: str) -> ToolInfo:
        with self._lock:
            info = self._status.get(name)
        return info or self.detect(name)

    def is_available(self, name: str) -> bool:
        return self.info(name).available

    def install_hint(self, name: str) -> str:
        spec = TOOLS.get(name, {})
        lines = [f"{name} is not installed or not in PATH.", "Install it with:"]
        for os_name, cmd in spec.get("install", {}).items():
            lines.append(f"  [{os_name}] {cmd}")
        if IS_WINDOWS:
            lines.insert(2, "  [windows] MiniSOC > Settings > Tools > 'Install missing tools' (or: python main.py"
                            " --install-tools) downloads the Windows build into MiniSOC\\tools - no admin needed")
        lines.append("Or set a custom executable path in Settings > Tools.")
        return "\n".join(lines)

    # ------------------------------------------------------------ execution
    def run(self, name: str, args: list[str], timeout: int = 600,
            on_line: Callable[[str], None] | None = None,
            cancel_event: threading.Event | None = None,
            graceful_stop: bool = False, cwd: str | None = None,
            on_stderr_line: Callable[[str], None] | None = None) -> ToolResult:
        """Run a tool with structured arguments.

        on_line is called for every stdout line (from the reader thread).
        graceful_stop sends SIGINT first on cancel (lets tshark flush pcap files).
        """
        path = self.find_binary(name)
        if not path:
            raise ToolNotAvailable(self.install_hint(name))
        for a in args:
            if not isinstance(a, str):
                raise TypeError("All tool arguments must be strings")
        cmd = self._command(path, args)
        if cwd is None and path.lower().endswith(".pl"):
            cwd = os.path.dirname(path)          # nikto.pl reads nikto.conf from its own folder
        log.info("Executing: %s", " ".join(cmd))
        start = time.time()
        popen_kwargs = dict(stdout=subprocess.PIPE, stderr=subprocess.PIPE, stdin=subprocess.DEVNULL,
                            text=True, encoding="utf-8", errors="replace", bufsize=1, cwd=cwd, env=self.tool_env())
        if IS_WINDOWS:
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP  # type: ignore[attr-defined]
        else:
            popen_kwargs["start_new_session"] = True
        try:
            proc = subprocess.Popen(cmd, **popen_kwargs)  # noqa: S603 - list args, no shell
        except OSError as exc:
            return ToolResult(cmd, None, "", "", 0.0, error=f"Failed to start {name}: {exc}")

        with self._lock:
            self._procs.add(proc)
        out_lines: list[str] = []
        err_lines: list[str] = []

        def reader(stream, sink, cb):
            try:
                for line in iter(stream.readline, ""):
                    clean = ANSI_RE.sub("", line.rstrip("\n"))
                    sink.append(clean)
                    if cb:
                        try:
                            cb(clean)
                        except Exception:  # noqa: BLE001
                            log.exception("on_line callback failed")
            except (ValueError, OSError):
                pass
            finally:
                try:
                    stream.close()
                except OSError:
                    pass

        t_out = threading.Thread(target=reader, args=(proc.stdout, out_lines, on_line), daemon=True)
        t_err = threading.Thread(target=reader, args=(proc.stderr, err_lines, on_stderr_line), daemon=True)
        t_out.start()
        t_err.start()

        timed_out = cancelled = False
        while True:
            try:
                proc.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                self._stop_process(proc, graceful_stop)
                break
            if timeout and time.time() - start > timeout:
                timed_out = True
                self._stop_process(proc, graceful_stop)
                break
        if (timed_out or cancelled) and path.startswith(WSL_PREFIX):
            try:
                subprocess.run([cmd[0], "-d", self.wsl_distro(), "-u", "root", "--exec", "pkill", "-f",
                                path[len(WSL_PREFIX):]], timeout=15, capture_output=True)
            except (OSError, subprocess.SubprocessError):
                pass
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self._kill(proc)
        t_out.join(timeout=5)
        t_err.join(timeout=5)
        with self._lock:
            self._procs.discard(proc)
        res = ToolResult(cmd, proc.returncode, "\n".join(out_lines), "\n".join(err_lines),
                         time.time() - start, timed_out, cancelled)
        if timed_out:
            res.error = f"{name} timed out after {timeout} seconds"
        log.info("%s finished rc=%s in %.1fs (timeout=%s cancelled=%s)", name, proc.returncode,
                 res.duration, timed_out, cancelled)
        return res

    def _stop_process(self, proc: subprocess.Popen, graceful: bool) -> None:
        if graceful:
            try:
                if IS_WINDOWS:
                    proc.send_signal(signal.CTRL_BREAK_EVENT)  # type: ignore[attr-defined]
                else:
                    os.killpg(proc.pid, signal.SIGINT)
                proc.wait(timeout=6)
                return
            except (OSError, subprocess.TimeoutExpired, ValueError):
                pass
        self._kill(proc)

    @staticmethod
    def _kill(proc: subprocess.Popen) -> None:
        try:
            if IS_WINDOWS:
                proc.kill()
            else:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            pass

    def kill_all(self) -> None:
        with self._lock:
            procs = list(self._procs)
        for p in procs:
            if p.poll() is None:
                log.info("Terminating running tool pid=%s", p.pid)
                self._stop_process(p, graceful=True)
