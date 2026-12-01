"""
Windows tool installer - downloads official Windows builds of the security
tools into MiniSOC/tools/ (no admin rights, no WSL, nothing outside the
project folder).

  nuclei        ProjectDiscovery release   nuclei_*_windows_amd64.zip  (+ templates)
  gobuster      OJ/gobuster release        gobuster_Windows_x86_64.zip
  nikto         sullo/nikto source zip     run with portable Strawberry Perl
  perl          Strawberry Perl portable   (needed by Nikto)
  whatweb       urbanadventurer/WhatWeb    run with Ruby (RubyInstaller, per-user)
  ruby          RubyInstaller 3.4 x64      installed per-user into tools/ruby
  theHarvester  laramies/theHarvester      pip-installed into tools/theHarvester/venv

Nmap and Wireshark/TShark need their own installers (drivers); MiniSOC
detects them in Program Files automatically.

Usage:  python main.py --install-tools     or   Settings > Tools > Install missing tools
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Callable

from core.config import TOOLS_DIR
from core.logger import get_logger
from core.tool_manager import IS_WINDOWS, ToolManager

log = get_logger("installer")
UA = {"User-Agent": "MiniSOC-installer/1.0", "Accept": "application/vnd.github+json"}

NIKTO_ZIP = "https://github.com/sullo/nikto/archive/refs/heads/master.zip"
WHATWEB_ZIP = "https://github.com/urbanadventurer/WhatWeb/archive/refs/heads/master.zip"
HARVESTER_ZIP = "https://github.com/laramies/theHarvester/archive/refs/heads/master.zip"
PERL_RELEASES = "https://strawberryperl.com/releases.json"


class InstallError(RuntimeError):
    pass


def safe_extract(zip_path: Path, dest: Path) -> None:
    """Extract a zip, refusing entries that would escape dest (zip-slip)."""
    dest = dest.resolve()
    with zipfile.ZipFile(zip_path) as z:
        for m in z.infolist():
            target = (dest / m.filename).resolve()
            if dest != target and dest not in target.parents:
                raise InstallError(f"Unsafe path in archive: {m.filename}")
        z.extractall(dest)


def pick_asset(release: dict, pattern: str) -> tuple[str, str]:
    rx = re.compile(pattern, re.I)
    for a in release.get("assets", []):
        if rx.search(a.get("name", "")):
            return a["name"], a["browser_download_url"]
    raise InstallError(f"No release asset matching {pattern} in {release.get('tag_name')}")


def pick_perl(releases: list[dict]) -> tuple[str, str]:
    for r in releases:
        if "x64" in r.get("archname", "") or "64bit" in json.dumps(r.get("edition", {})):
            url = ((r.get("edition") or {}).get("portable") or {}).get("url")
            if url:
                return r.get("version", "?"), url
    raise InstallError("No 64-bit portable Strawberry Perl found")


def pick_ruby(releases: list[dict], series: str = "3.4") -> tuple[str, str]:
    for r in releases:
        tag = r.get("tag_name", "")
        if tag.startswith(f"RubyInstaller-{series}.") and not r.get("prerelease"):
            name, url = pick_asset(r, r"^rubyinstaller-[\d.]+-\d+-x64\.exe$")
            return tag, url
    raise InstallError(f"No RubyInstaller {series}.x release found")


class ToolInstaller:
    def __init__(self, tools: ToolManager, say: Callable[[str], None] | None = None,
                 http_get_json=None, download=None):
        self.tools = tools
        self.say = say or (lambda m: log.info(m))
        self.dl_dir = TOOLS_DIR / "_downloads"
        self._get_json = http_get_json or self._http_json
        self._download = download or self._http_download

    # -------------------------------------------------------------- http
    @staticmethod
    def _http_json(url: str):
        import requests
        r = requests.get(url, headers=UA, timeout=60)
        r.raise_for_status()
        return r.json()

    def _http_download(self, url: str, dest: Path) -> Path:
        import requests
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".part")
        with requests.get(url, headers={"User-Agent": UA["User-Agent"]}, stream=True, timeout=60,
                          allow_redirects=True) as r:
            r.raise_for_status()
            total = int(r.headers.get("content-length") or 0)
            done, last = 0, -10
            with open(tmp, "wb") as fh:
                for chunk in r.iter_content(chunk_size=1 << 20):
                    fh.write(chunk)
                    done += len(chunk)
                    pct = int(done * 100 / total) if total else -1
                    if total and pct >= last + 10:
                        last = pct
                        self.say(f"      {dest.name}: {pct}% of {total / 1048576:.0f} MB")
        tmp.replace(dest)
        return dest

    def _fetch_zip(self, url: str, name: str, target: Path) -> None:
        z = self.dl_dir / name
        self.say(f"    downloading {url}")
        self._download(url, z)
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
        target.mkdir(parents=True, exist_ok=True)
        self.say(f"    extracting to {target}")
        safe_extract(z, target)
        try:
            z.unlink()
        except OSError:
            pass

    def _run(self, cmd: list[str], timeout: int = 900, cwd: str | None = None, env: dict | None = None) -> int:
        """Run a command with output to a temp file (no pipes -> cannot hang on Windows) and a hard timeout
        that kills the whole process tree."""
        import tempfile
        self.say("    $ " + " ".join(cmd))
        with tempfile.TemporaryFile(mode="w+b") as out:
            p = subprocess.Popen(cmd, stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, cwd=cwd, env=env,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if IS_WINDOWS else 0)
            try:
                rc = p.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                if IS_WINDOWS:
                    subprocess.run(["taskkill", "/PID", str(p.pid), "/T", "/F"], capture_output=True)
                else:
                    p.kill()
                try:
                    p.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    pass
                self.say(f"      (stopped after {timeout}s)")
                rc = -1
            out.seek(0)
            text = out.read().decode("utf-8", "replace")
        for ln in text.strip().splitlines()[-6:]:
            self.say("      " + ln[:200])
        return rc

    # ------------------------------------------------------------- steps
    def install_nuclei(self) -> None:
        rel = self._get_json("https://api.github.com/repos/projectdiscovery/nuclei/releases/latest")
        name, url = pick_asset(rel, r"_windows_amd64\.zip$")
        self._fetch_zip(url, name, TOOLS_DIR / "nuclei")
        exe = TOOLS_DIR / "nuclei" / "nuclei.exe"
        if exe.exists():
            self.say("    updating nuclei templates (first time takes a few minutes) ...")
            if self._run([str(exe), "-update-templates", "-silent", "-duc"], timeout=300) != 0:
                self.say("    template download not finished - Nuclei completes it automatically on its first scan")

    def install_gobuster(self) -> None:
        rel = self._get_json("https://api.github.com/repos/OJ/gobuster/releases/latest")
        name, url = pick_asset(rel, r"^gobuster_Windows_x86_64\.zip$")
        self._fetch_zip(url, name, TOOLS_DIR / "gobuster")

    def install_perl(self) -> None:
        if (TOOLS_DIR / "perl" / "perl" / "bin" / "perl.exe").exists():
            self.say("    portable Perl already present")
            return
        ver, url = pick_perl(self._get_json(PERL_RELEASES))
        self.say(f"    Strawberry Perl {ver} portable (large download, ~200 MB)")
        self._fetch_zip(url, "strawberry-perl-portable.zip", TOOLS_DIR / "perl")

    def install_nikto(self) -> None:
        self.install_perl()
        self._fetch_zip(NIKTO_ZIP, "nikto.zip", TOOLS_DIR / "nikto")
        if not list((TOOLS_DIR / "nikto").rglob("nikto.pl")):
            raise InstallError("nikto.pl is missing after extraction - your antivirus most likely quarantined it "
                               "(Nikto is commonly flagged as a 'hacking tool'). Allow/restore it in your antivirus "
                               "or add an exclusion for the MiniSOC\\tools folder, then install Nikto again.")

    def install_ruby(self) -> None:
        ruby = TOOLS_DIR / "ruby" / "bin" / "ruby.exe"
        if not ruby.exists():
            tag, url = pick_ruby(self._get_json(
                "https://api.github.com/repos/oneclick/rubyinstaller2/releases?per_page=60"))
            exe = self.dl_dir / url.rsplit("/", 1)[-1]
            self.say(f"    downloading {tag}")
            self._download(url, exe)
            self.say("    installing Ruby for the current user only (silent, no admin) ...")
            rc = self._run([str(exe), "/verysilent", "/currentuser", "/norestart", "/suppressmsgboxes",
                            f"/dir={TOOLS_DIR / 'ruby'}",
                            "/mergetasks=!assocfiles,!modpath,!ridkinstall,!defaultutf8"], timeout=900)
            if rc != 0 or not ruby.exists():
                raise InstallError(f"RubyInstaller exited with code {rc}")
        self.say("    installing Ruby gems needed by WhatWeb (addressable, getoptlong) ...")
        gem = ruby.parent / "gem"                     # RubyGems' launcher script (a Ruby file)
        rc = self._run([str(ruby), str(gem), "install", "addressable", "getoptlong", "--no-document"],
                       timeout=600, env=ToolManager.tool_env())
        if rc != 0:
            raise InstallError("gem install failed (see messages above)")

    def install_whatweb(self) -> None:
        self.install_ruby()
        if not list((TOOLS_DIR / "whatweb").rglob("whatweb")):
            self._fetch_zip(WHATWEB_ZIP, "whatweb.zip", TOOLS_DIR / "whatweb")

    def install_theharvester(self) -> None:
        venv = TOOLS_DIR / "theHarvester" / "venv"
        py = venv / ("Scripts/python.exe" if IS_WINDOWS else "bin/python")
        if not py.exists():
            self.say("    creating a separate Python environment for theHarvester ...")
            rc = self._run([sys.executable, "-m", "venv", str(venv)], timeout=300)
            if rc != 0:
                raise InstallError("could not create virtual environment")
        self._run([str(py), "-m", "pip", "install", "--upgrade", "pip"], timeout=600)
        rc = self._run([str(py), "-m", "pip", "install", HARVESTER_ZIP], timeout=1800)
        if rc != 0:
            raise InstallError("pip install of theHarvester failed (see messages above). OSINT still works "
                               "with the built-in crt.sh / HackerTarget sources.")

    STEPS = {
        "nuclei": ("Nuclei", install_nuclei),
        "gobuster": ("Gobuster", install_gobuster),
        "nikto": ("Nikto (+ portable Perl)", install_nikto),
        "whatweb": ("WhatWeb (+ Ruby)", install_whatweb),
        "theHarvester": ("theHarvester", install_theharvester),
    }

    def install(self, names: list[str] | None = None, force: bool = False) -> dict:
        if not IS_WINDOWS and os.environ.get("MINISOC_INSTALLER_ANY_OS") != "1":
            self.say("[!] The built-in installer is for Windows. On Kali/Debian run:\n"
                     "    sudo apt install -y nmap tshark nikto gobuster whatweb nuclei theharvester whois dnsutils")
            return {}
        TOOLS_DIR.mkdir(parents=True, exist_ok=True)
        self.dl_dir.mkdir(parents=True, exist_ok=True)
        status = self.tools.detect_all()
        results: dict[str, str] = {}
        todo = names or list(self.STEPS)
        for i, key in enumerate(todo, start=1):
            label, fn = self.STEPS[key]
            if not force and status.get(key) and status[key].available:
                results[key] = "already installed"
                self.say(f"[{i}/{len(todo)}] {label}: already installed ({status[key].path})")
                continue
            self.say(f"[{i}/{len(todo)}] Installing {label} ...")
            try:
                fn(self)
                info = self.tools.detect(key)
                results[key] = "installed" if info.available else "installed but not detected"
                self.say(f"[+] {label}: {results[key]} {info.version}")
            except Exception as exc:  # noqa: BLE001
                log.exception("install %s failed", key)
                results[key] = f"failed: {exc}"
                self.say(f"[!] {label} failed: {exc}")
        for key in ("nmap", "tshark"):
            if not (status.get(key) and status[key].available):
                self.say(f"[!] {key} is not installed: install it with its official installer "
                         f"({'https://nmap.org/download.html' if key == 'nmap' else 'https://www.wireshark.org/download.html'})"
                         " - it needs administrator rights for its capture driver.")
        shutil.rmtree(self.dl_dir, ignore_errors=True)
        self.tools.detect_all()
        self.say("[+] Done: " + ", ".join(f"{k}={v}" for k, v in results.items()))
        return results
