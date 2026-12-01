"""Run a real SOC exercise through MiniSOC so the dashboard fills with genuine activity.

Nothing here inserts fake data: every number comes from MiniSOC doing real work -
real failed sign-ins, real scans of THIS computer and of Nmap's official test host,
real threat-intelligence lookups, a real packet capture, the sample company log and a PDF report.

Run it while MiniSOC is running:
    venv\\Scripts\\python.exe run_activity.py
"""
from __future__ import annotations

import getpass
import sys
import threading
import time
from pathlib import Path

import requests

BASE = "http://127.0.0.1:5000"
HERE = Path(__file__).resolve().parent
H = {"X-Requested-With": "MiniSOC"}

s = requests.Session()
s.headers.update(H)
done: list[str] = []
skipped: list[str] = []


def say(msg: str) -> None:
    print(time.strftime("%H:%M:%S"), msg, flush=True)


def api(method: str, path: str, body: dict | None = None, ok_codes=(200,)) -> dict:
    r = s.request(method, BASE + path, json=body or {}, timeout=60)
    if r.status_code not in ok_codes:
        try:
            raise RuntimeError(r.json().get("error") or r.text[:200])
        except ValueError:
            raise RuntimeError(f"HTTP {r.status_code}")
    return r.json().get("data") if r.headers.get("content-type", "").startswith("application/json") else {}


def wait_job(job: dict, label: str, limit: int = 1200) -> dict | None:
    jid, since, start = job["id"], 0, time.time()
    while time.time() - start < limit:
        v = api("GET", f"/api/jobs/{jid}?since={since}")
        since = v["next"]
        if v.get("progress"):
            print(f"          ... {label}: {v['progress']}   ", end="\r", flush=True)
        if v["status"] != "running":
            print(" " * 70, end="\r")
            if v["status"] == "done":
                return v
            raise RuntimeError(v.get("error") or v["status"])
        time.sleep(3)
    api("POST", f"/api/jobs/{jid}/cancel")
    raise RuntimeError("took too long - cancelled")


def step(name: str, fn) -> None:
    say(f"[*] {name}")
    try:
        fn()
        done.append(name)
        say(f"[+] {name} - done")
    except Exception as exc:  # noqa: BLE001 - keep going with the other steps
        skipped.append(f"{name}: {exc}")
        say(f"[!] {name} - skipped: {exc}")


# ------------------------------------------------------------------ steps
def failed_logins():
    for i in range(3):
        requests.post(BASE + "/api/login", json={"username": "attacker-test", "password": f"guess{i}"},
                      headers=H, timeout=20)
        time.sleep(1)


def watch_sample_log():
    p = HERE / "sample_logs" / "company_server.log"
    if not p.exists():
        raise RuntimeError("sample_logs\\company_server.log not found")
    paths = [x["path"].lower() for x in api("GET", "/api/logs/state").get("paths", [])]
    if str(p).lower() in paths:
        say("          already monitored")
        return
    api("POST", "/api/logs/paths", {"path": str(p)})
    time.sleep(5)


net_started = False


def start_network_monitor():
    global net_started
    api("POST", "/api/network/start", {"interface": "", "bpf": "", "engine": "scapy"})
    net_started = True


capture = {}


def start_capture():
    info = api("GET", "/api/tshark/info")
    ifaces = info.get("interfaces") or []
    if not ifaces:
        raise RuntimeError(info.get("error") or "no capture interface found")
    capture["iface"] = ifaces[0]
    api("POST", "/api/tshark/start", {"interface": ifaces[0]["name"], "filter": "", "duration": 90,
                                      "max_packets": 20000})
    say(f"          capturing 90 s on {ifaces[0]['label']}")


def nmap(target: str, profile: str):
    def run():
        job = api("POST", "/api/nmap/scan", {"target": target, "profile": profile, "timing": "T4 (fast)",
                                              "authorized": True})
        wait_job(job, f"Nmap {target}")
    return run


def ioc_lookups():
    values = ["8.8.8.8", "1.1.1.1", "example.com", "http://testphp.vulnweb.com/login.php",
              "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"]   # EICAR test-file hash
    feeds = HERE / "database" / "feeds"
    for key, n in (("feodo", 2), ("tor", 1), ("openphish", 1)):
        f = feeds / f"{key}.txt"
        if f.exists():   # real entries from the downloaded threat feeds -> real Malicious/Suspicious verdicts
            lines = [ln.strip() for ln in f.read_text(errors="ignore").splitlines()
                     if ln.strip() and not ln.startswith(("#", ";", "!"))]
            values += lines[:n]
    job = api("POST", "/api/ioc/analyze", {"values": values, "whois": False})
    wait_job(job, "IOC lookups", limit=600)


def osint():
    job = api("POST", "/api/osint", {"domain": "example.com", "whois": True, "dns": True, "crtsh": True,
                                     "harvester": False, "whatweb": False})
    wait_job(job, "OSINT", limit=600)


def web_scan():
    job = api("POST", "/api/webscan", {"url": "http://127.0.0.1:5000", "tools": ["nikto", "nuclei"],
                                       "authorized": True, "nuclei_severity": "info,low,medium,high,critical"})
    wait_job(job, "Web scan", limit=1800)


def stop_monitors():
    if net_started:
        api("POST", "/api/network/stop")
    if capture:
        for _ in range(40):
            if not api("GET", "/api/tshark/status").get("running"):
                break
            time.sleep(3)


def report():
    job = api("POST", "/api/reports", {"title": "MiniSOC Security Assessment Report", "period": "Last 24 hours"})
    if isinstance(job, dict) and job.get("id") and job.get("status") == "running":
        wait_job(job, "Report", limit=300)


def main():
    print("=" * 66)
    print(" MiniSOC activity run - real scans and detections, no fake data")
    print("=" * 66)
    try:
        requests.get(BASE + "/api/me", timeout=10)
    except requests.RequestException:
        sys.exit("MiniSOC is not running. Start it first (RESTART_MINISOC.bat), then run this again.")
    print("This will scan ONLY this computer (127.0.0.1) and scanme.nmap.org (Nmap's official test host),")
    print("look up public indicators, capture this PC's traffic for 90 seconds and make 3 failed sign-ins")
    print("(your Telegram bot will get a brute-force alert). It takes about 15-25 minutes.\n")
    if input("Type YES to confirm you are authorized and want to continue: ").strip().upper() != "YES":
        sys.exit("Cancelled.")
    user = input("MiniSOC admin username: ").strip()
    pw = getpass.getpass("Password (hidden): ")

    step("3 failed sign-ins (brute-force alert + Telegram message)", failed_logins)
    r = s.post(BASE + "/api/login", json={"username": user, "password": pw}, timeout=20)
    if r.status_code != 200:
        sys.exit("Sign-in failed - check the username and password.")
    say("[+] signed in")

    step("Watch the sample company log (sample_logs\\company_server.log)", watch_sample_log)
    step("Start network monitoring", start_network_monitor)
    step("Start a 90-second Wireshark/TShark capture", start_capture)
    step("Nmap quick scan of this PC (127.0.0.1)", nmap("127.0.0.1", "Quick Scan (top 100 TCP)"))
    step("Nmap service/version scan of this PC", nmap("127.0.0.1", "Service & Version Detection"))
    step("Nmap quick scan of scanme.nmap.org", nmap("scanme.nmap.org", "Quick Scan (top 100 TCP)"))
    step("IOC lookups (clean, malicious and phishing indicators)", ioc_lookups)
    step("OSINT on example.com (WHOIS, DNS, subdomains)", osint)
    step("Web vulnerability scan of MiniSOC itself (Nikto + Nuclei)", web_scan)
    step("Stop network monitoring and finish the capture", stop_monitors)
    step("Generate a PDF report (last 24 hours)", report)

    print("\n" + "=" * 66)
    print(f" Finished: {len(done)} step(s) done, {len(skipped)} skipped")
    for x in skipped:
        print("   - skipped:", x)
    print(" Open http://127.0.0.1:5000 and press F5 to see the dashboard.")
    print("=" * 66)


if __name__ == "__main__":
    main()
