"""
MiniSOC - Mini Security Operations Center
=========================================

Launch:
    python main.py                 # web interface on http://127.0.0.1:5000 (opens your browser)
    python main.py --port 8080     # use another port
    python main.py --desktop       # desktop (CustomTkinter) interface instead of the browser
    python main.py --check         # print dependency / tool status and exit
    python main.py --demo-data     # load demo logs + demo PCAP into the database, then start
    sudo -E python3 main.py        # Linux: enables Scapy packet sniffing, SYN/OS/UDP Nmap scans
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

MIN_PY = (3, 10)
REQUIRED = ("flask", "psutil", "pandas", "matplotlib", "reportlab", "requests")


def _venv_python() -> Path:
    return ROOT / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _install_vscode_config() -> None:
    """Copy vscode_config/*.json into .vscode/ so F5 has ready-made run configurations."""
    import shutil
    src, dst = ROOT / "vscode_config", ROOT / ".vscode"
    if not src.is_dir():
        return
    try:
        dst.mkdir(exist_ok=True)
        for f in src.glob("*.json"):
            if not (dst / f.name).exists():
                shutil.copy2(f, dst / f.name)
    except OSError:
        pass


def bootstrap() -> None:
    """Self-setup: when packages are missing, create ./venv, install requirements and restart inside it.

    This makes 'Run Python File' / F5 in VS Code work with any Python 3.10+ interpreter.
    """
    import subprocess
    _install_vscode_config()
    if os.environ.get("MINISOC_NO_BOOTSTRAP") or all(_has(m) for m in REQUIRED):
        return
    vpy = _venv_python()
    running_in_venv = vpy.exists() and Path(sys.executable).resolve() == vpy.resolve()
    if running_in_venv or os.environ.get("MINISOC_BOOTSTRAPPED"):
        print("[*] Installing missing packages into the current environment ...")
        subprocess.call([sys.executable, "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")])
        return
    print("=" * 64 + "\n MiniSOC first-time setup (only once, takes a few minutes)\n" + "=" * 64)
    if not vpy.exists():
        print(f"[*] Creating virtual environment in {ROOT / 'venv'} ...")
        subprocess.check_call([sys.executable, "-m", "venv", str(ROOT / "venv")])
    check = subprocess.call([str(vpy), "-c", "import " + ", ".join(REQUIRED)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if check != 0:
        print("[*] Installing Python packages from requirements.txt ...")
        subprocess.call([str(vpy), "-m", "pip", "install", "--upgrade", "pip"])
        rc = subprocess.call([str(vpy), "-m", "pip", "install", "-r", str(ROOT / "requirements.txt")])
        if rc != 0:
            print("[!] pip install failed - check your internet connection and run again.")
            sys.exit(1)
    print("[+] Setup complete - starting MiniSOC ...\n")
    env = dict(os.environ, MINISOC_BOOTSTRAPPED="1")
    sys.exit(subprocess.call([str(vpy), str(ROOT / "main.py"), *sys.argv[1:]], env=env))


def check_environment() -> int:
    from core.config import APP_FULL_NAME, APP_VERSION
    from core.tool_manager import PYTHON_LIBS, ToolManager, is_admin, python_lib_status
    print(f"{APP_FULL_NAME} v{APP_VERSION}")
    print(f"Python {sys.version.split()[0]}  |  privileges: {'root/Administrator' if is_admin() else 'standard user'}")
    print("\nPython libraries:")
    for name, ok in python_lib_status().items():
        print(f"  [{'OK' if ok else '--'}] {name:<14} {PYTHON_LIBS[name]}")
    try:
        import tkinter  # noqa: F401
        print("  [OK] tkinter        GUI toolkit")
    except ImportError:
        print("  [!!] tkinter        MISSING - install python3-tk (sudo apt install python3-tk)")
    print("\nExternal security tools:")
    tm = ToolManager()
    for name, info in tm.detect_all().items():
        mark = "OK" if info.available else "--"
        print(f"  [{mark}] {name:<13} {info.version or '':<12} {info.path or 'not found - ' + next(iter(info.install.values()))}")
    return 0


def load_demo_data(controller) -> None:
    """Demo data was removed on request - MiniSOC only shows live data."""
    print("Demo data is disabled: MiniSOC only records live data.")
    return


def _old_load_demo_data(controller) -> None:
    from core.config import SAMPLE_LOGS_DIR, SAMPLE_PCAP_PATH
    from core.traffic_analyzer import TrafficAnalyzer
    from integrations.pcap_parser import read_pcap
    for f in sorted(SAMPLE_LOGS_DIR.glob("*.log")):
        controller.log_monitor.analyze_file_once(str(f))
    if SAMPLE_PCAP_PATH.exists():
        _, dets = TrafficAnalyzer().analyze_packets(read_pcap(SAMPLE_PCAP_PATH))
        for d in dets:
            controller.db.add_network_event("detection", "", d.src, None, d.dst.split(",")[0], None, None, d.severity,
                                            f"{d.rule}: {d.description}", "demo-pcap")
            controller.alerts.raise_alert(d.severity, d.rule, d.description, "Wireshark Analyzer (demo)",
                                          src_ip=d.src, dst_ip=d.dst.split(",")[0])
    print("Demo data loaded.")


def main() -> int:
    parser = argparse.ArgumentParser(description="MiniSOC - Mini Security Operations Center")
    parser.add_argument("--check", action="store_true", help="show dependency/tool status and exit")
    parser.add_argument("--demo-data", action="store_true", help="analyse bundled demo logs/PCAP before start")
    parser.add_argument("--no-login", action="store_true", help="desktop mode: skip login if a user exists")
    parser.add_argument("--install-tools", action="store_true",
                        help="Windows: download the missing security tools into MiniSOC\\tools and exit")
    parser.add_argument("--update-feeds", action="store_true", help="download the free threat-intel feeds and exit")
    parser.add_argument("--desktop", action="store_true", help="use the desktop (Tkinter) GUI instead of the web UI")
    parser.add_argument("--host", default="127.0.0.1", help="web UI bind address (default 127.0.0.1 = this PC only)")
    parser.add_argument("--port", type=int, default=5000, help="web UI port (default 5000)")
    parser.add_argument("--no-browser", action="store_true", help="do not open the browser automatically")
    args = parser.parse_args()

    if sys.version_info < MIN_PY:
        print(f"MiniSOC needs Python {MIN_PY[0]}.{MIN_PY[1]}+ (3.12 recommended). Found {sys.version.split()[0]}")
        return 1
    os.chdir(ROOT)
    bootstrap()
    if args.check:
        return check_environment()
    if args.install_tools or args.update_feeds:
        from core.controller import AppController
        os.environ["MINISOC_NO_FEEDS"] = "1"
        ctl = AppController()
        try:
            if args.update_feeds:
                print("[*] Updating threat-intelligence feeds ...")
                ctl.update_feeds(force=True, log_fn=print)
            if args.install_tools:
                from core.tool_installer import ToolInstaller
                ToolInstaller(ctl.tools, print).install()
        finally:
            ctl.shutdown()
        return 0
    if not args.desktop:
        return run_web(args)

    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("ERROR: Tkinter is not available.\n  Debian/Kali/Ubuntu: sudo apt install python3-tk\n"
              "  Fedora: sudo dnf install python3-tkinter\n  Windows/macOS: reinstall Python from python.org "
              "with Tcl/Tk enabled")
        return 1
    missing = [m for m in ("psutil", "matplotlib", "reportlab", "pandas") if not _has(m)]
    if missing:
        print(f"ERROR: required Python packages missing: {', '.join(missing)}\n"
              f"  Install with: pip install -r requirements.txt")
        return 1

    from core.controller import AppController
    from core.logger import get_logger
    controller = AppController()
    log = get_logger("main")
    if args.demo_data:
        load_demo_data(controller)

    try:
        from gui.app import MiniSOCApp
        app = MiniSOCApp(controller, skip_login=args.no_login and controller.db.user_count() > 0)
    except Exception as exc:  # noqa: BLE001
        log.exception("GUI failed to start")
        print(f"ERROR: could not start the GUI: {exc}\n(no display? On a server use 'ssh -X' or run locally)")
        controller.shutdown()
        return 1
    try:
        app.mainloop()
    except KeyboardInterrupt:
        pass
    finally:
        controller.shutdown()
    return 0


def run_web(args) -> int:
    missing = [m for m in ("flask", "psutil", "matplotlib", "reportlab", "pandas") if not _has(m)]
    if missing:
        print(f"ERROR: required Python packages missing: {', '.join(missing)}\n"
              f"  Install with: pip install -r requirements.txt")
        return 1
    import socket
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        if s.connect_ex(("127.0.0.1", args.port)) == 0:
            print(f"Port {args.port} is already in use - MiniSOC may already be running at http://127.0.0.1:{args.port}\n"
                  f"Use --port to pick another port.")
            if not args.no_browser:
                import webbrowser
                webbrowser.open(f"http://127.0.0.1:{args.port}")
            return 1
    from core.controller import AppController
    from web.server import run_server
    controller = AppController()
    if args.demo_data:
        load_demo_data(controller)
    _auto_repair_tools(controller)
    try:
        run_server(controller, args.host, args.port, open_browser=not args.no_browser)
    except KeyboardInterrupt:
        pass
    finally:
        print("Stopping MiniSOC ...")
        controller.shutdown()
    return 0


def _auto_repair_tools(controller) -> None:
    """On Windows, install/repair missing security tools in the background at startup."""
    from core.config import TOOLS_DIR
    from core.tool_manager import IS_WINDOWS
    if not IS_WINDOWS or os.environ.get("MINISOC_NO_AUTOINSTALL") == "1":
        return
    import logging
    import threading
    log = logging.getLogger("minisoc.autoinstall")

    def work():
        try:
            from core.tool_installer import ToolInstaller
            status = controller.tools.detect_all()
            blocked = TOOLS_DIR / ".nikto_blocked"
            todo = [k for k in ToolInstaller.STEPS
                    if not (status.get(k) and status[k].available) and not (k == "nikto" and blocked.exists())]
            if not todo:
                return
            log.info("Auto-installing/repairing tools: %s", todo)
            res = ToolInstaller(controller.tools, lambda m: log.info("%s", m)).install(todo)
            if "nikto" in res and "antivirus" in str(res.get("nikto", "")):
                blocked.write_text("nikto.pl was quarantined by antivirus; use Settings > Tools to retry\n")
            log.info("Auto-install finished: %s", res)
            controller.tools.detect_all()
            controller.events.publish("tools.updated", None)
        except Exception:  # noqa: BLE001 - never break startup
            log.exception("Auto-install failed")

    threading.Thread(target=work, name="tool-autoinstall", daemon=True).start()


def _has(module: str) -> bool:
    import importlib.util
    return importlib.util.find_spec(module) is not None


if __name__ == "__main__":
    sys.exit(main())
