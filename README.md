# MiniSOC – Mini Security Operations Center

A Security Operations Center built in Python. It brings network monitoring, Kali Linux tools, IOC investigation, log analysis, alert and incident management, and PDF reporting together in one dark-themed interface.

**Web interface on localhost (default):** `python main.py` starts the server and opens **http://127.0.0.1:5000** in your browser. It is served by Flask (waitress when installed) and bound to 127.0.0.1, so only this computer can reach it. In VS Code, press **F5**; on Windows you can also double-click **SETUP_AND_RUN.bat**. The first run creates the `venv` and installs everything automatically.

**Desktop interface (optional):** `python main.py --desktop` opens the same modules in a CustomTkinter window.

> **Legal notice:** Only scan systems you own or have **written authorization** to test. MiniSOC asks you to confirm authorization before every active scan, writes that confirmation to an audit log, and can block anything outside an authorized scope list (Settings → Authorized Scope).

---

## 1. Features

| # | Module | What it does |
|---|--------|--------------|
| 1 | **SOC Dashboard** | KPI cards (events, Critical/High/Medium/Low alerts, open incidents, suspicious IPs, active connections), alert severity chart, 24-hour alert timeline, protocol donut, CPU/RAM/disk, network throughput, recent alerts/incidents/scans. Auto-refreshes. |
| 2 | **Network Monitoring** | Live packet capture with Scapy (when you have root), or an unprivileged psutil connection monitor. Shows TCP/UDP/ICMP/DNS counters, live packet table, active connections with suspicious-port flags, interfaces and detections. |
| 3 | **Nmap Scanner** | 8 profiles: host discovery, quick, top-1000, full, service/version, OS detection, aggressive, UDP. Ports, timing, -Pn and NSE options. Parses XML into results/host tables, open-port and service charts, risk classification of exposed services, and scan history. |
| 4 | **Wireshark / TShark** | Pick an interface, set a BPF filter, duration and packet limit, then start/stop a live capture saved as **.pcap**. Opens and analyses saved PCAP/PCAPNG files (TShark → Scapy → built-in parser fallback). Includes packet details, protocol hierarchy, top talkers, conversations and suspicious-pattern detection. |
| 5 | **IOC Analyzer** | Accepts IPs, domains, URLs and MD5/SHA1/SHA256 hashes, including defanged forms like `hxxp://evil[.]com`. Runs validation, DNS, reverse DNS, WHOIS/RDAP and GeoIP, plus heuristics. Queries VirusTotal, AbuseIPDB, AlienVault OTX, URLhaus and MalwareBazaar concurrently with asyncio. Supports bulk mode and keeps a history. |
| 6 | **Vulnerability Scanner** | WhatWeb, Nikto, Gobuster and Nuclei run in sequence with progress, cancel and live console output. Findings are parsed with severities and kept in a searchable history. |
| 7 | **OSINT** | WHOIS, DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA/CAA), SPF check, crt.sh certificate-transparency subdomains, theHarvester emails/hosts/IPs, and WhatWeb technologies. |
| 8 | **Log Monitoring** | Real-time monitoring of files and folders with Watchdog (polling fallback), with rotation-safe read positions. Detects SSH/Windows/web brute force, SQLi, XSS, path traversal, command injection, web shells, scanners, sudo abuse, new users, audit-log clearing and more. |
| 9 | **Alerts & Incidents** | Central alert engine with de-duplication and auto-escalation to incidents. Alerts move New → Acknowledged → Closed; incidents move Open → Investigating → Resolved. Supports assignment, analyst notes timeline, linked alerts and manual escalation. |
| 10 | **Reports** | PDF report (ReportLab + Pandas + Matplotlib) with executive summary, charts, alerts, incident history with notes, network summary, scans, vulnerability findings, IOC results, log analysis and recommendations. Includes report history and CSV export of every dataset. |
| 11 | **Settings** | Analyst profile, detection thresholds, tool timeouts, API keys, tool detection with install instructions and custom paths, authorized scope, user accounts and password change, database backup/purge. |

**Honest threat intelligence:** an IOC is only marked **MALICIOUS** when an external intel source confirms it. Missing API keys show as *Not configured* and give an **UNKNOWN** verdict, never "clean". Heuristic results are labelled *unconfirmed*.

---

## 2. Architecture

```
GUI (CustomTkinter pages)                      gui/
        │  run_task() → worker thread pool, results back via UI queue
        ▼
AppController                                  core/controller.py
        │
        ├── ScanService ─────────────────────── core/scan_service.py
        ├── ToolManager (detect, safe subprocess,  core/tool_manager.py
        │   timeouts, cancel, kill on exit)
        ├── Integrations ────────────────────── integrations/*.py
        │     nmap · tshark · nikto · gobuster · whatweb · nuclei · theHarvester
        │     whois/dns · threat_intel · ioc_engine · network_capture · pcap_parser
        ├── Analyzers: TrafficAnalyzer, LogAnalyzer, LogMonitor
        ▼
Result parsing & normalization  →  SQLite (core/database.py)
        ▼
AlertEngine (dedup, escalation) → EventBus → Dashboard / Alerts / Incidents
        ▼
ReportGenerator → PDF / CSV (core/report_generator.py)
```

**Safety and reliability**
* External tools run with **argument lists only** (`shell=False`). All targets, ports, URLs, BPF filters, wordlists and tags are validated, and values starting with `-` are rejected to prevent argument injection. Nmap targets are placed after `--`.
* Each tool has a timeout and can be cancelled. Tools run in their own process group, so a timeout, cancel or exit kills the whole tree. TShark gets SIGINT first so the PCAP is flushed.
* Long operations run in a `ThreadPoolExecutor`. Tk widgets are only touched on the main thread through a UI queue, so the GUI never freezes.
* SQLite runs in WAL mode with a re-entrant lock, foreign keys, and a whitelist for updatable columns.
* Passwords are stored as PBKDF2-HMAC-SHA256 (200k iterations, per-user salt). The first run creates the admin account; there is no default password.
* On shutdown MiniSOC stops monitors, captures and scans, kills child processes, stops the scheduler and closes the database.

---

## 3. Project structure

```
MiniSOC/
├── main.py                 entry point  (python main.py -> http://127.0.0.1:5000)
├── SETUP_AND_RUN.bat       Windows one-click: create venv, install packages, start
├── INSTALL_SECURITY_TOOLS.bat  Windows: Nmap, Wireshark/TShark, Nuclei via winget
├── web/        server.py (Flask REST API + background jobs), static/ (index.html, app.js, app.css)
├── requirements.txt
├── README.md
├── .vscode/                launch configs (Run, Demo data, Check tools, Tests)
├── gui/        app.py, sidebar.py, login.py, common.py, compat.py, dashboard.py,
│               network_monitor.py, nmap_scanner.py, wireshark.py, ioc_analyzer.py,
│               vulnerability_scanner.py, osint.py, log_monitor.py, alerts.py,
│               incidents.py, reports.py, settings.py
├── core/       config.py, database.py, controller.py, tool_manager.py, event_manager.py,
│               alert_engine.py, logger.py, validators.py, traffic_analyzer.py,
│               log_analyzer.py, log_monitor.py, scan_service.py, scheduler.py,
│               report_generator.py
├── integrations/  nmap_integration.py, tshark_integration.py, nikto_integration.py,
│               gobuster_integration.py, whatweb_integration.py, nuclei_integration.py,
│               harvester_integration.py, whois_dns.py, threat_intel.py, ioc_engine.py,
│               network_capture.py, pcap_parser.py
├── database/   minisoc.db (created automatically)
├── reports/    generated PDF reports
├── captures/   PCAP files from TShark captures
├── logs/       minisoc.log (application + audit log)
├── assets/     sample_logs/, wordlists/common.txt, sample_traffic.pcap, generate_sample_pcap.py
└── tests/      test_backend.py (22 tests), gui_smoke.py, fake_tools/ (tool emulators)
```

### Database (SQLite, `database/minisoc.db`)

These are the 11 required tables, plus `incident_notes` and `log_events`:

| Table | Purpose | Key relations |
|-------|---------|---------------|
| `users` | analysts, PBKDF2 hashes, roles | — |
| `settings` | key/value configuration | — |
| `network_events` | detections, connections, traffic stats, audit records | — |
| `packet_captures` | TShark captures (file, interface, count) | `user_id → users` |
| `scan_results` | every Nmap/web/OSINT scan, command, raw output, JSON | `user_id → users` |
| `vulnerability_findings` | normalized findings | `scan_id → scan_results` (CASCADE) |
| `ioc_analysis` | IOC verdicts, sources, enrichment JSON | `user_id → users` |
| `alerts` | alerts with dedup key, count, status | `incident_id → incidents` |
| `incidents` | incident lifecycle | — |
| `incident_notes` | analyst notes timeline | `incident_id → incidents` (CASCADE) |
| `monitored_logs` | watched paths, read position and inode | — |
| `log_events` | log detections | `log_id → monitored_logs` |
| `reports` | generated reports | `user_id → users` |

---

## 4. Installation

### Kali Linux / Debian / Ubuntu (recommended)

```bash
# 1. System packages: Python Tk + the security tools
sudo apt update
sudo apt install -y python3 python3-venv python3-tk \
     nmap tshark nikto gobuster whatweb nuclei theharvester whois dnsutils
sudo usermod -aG wireshark $USER        # allow TShark capture without root (log out/in)
nuclei -update-templates                 # download Nuclei templates once

# 2. Python environment
cd MiniSOC
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# 3. Run
python main.py
```

To get **packet-level sniffing (Scapy)** and **SYN/OS/UDP Nmap scans**, start with root while keeping the venv:

```bash
sudo -E venv/bin/python main.py
```

### Windows 10/11

1. Install **Python 3.12** from python.org and tick *Add to PATH* (Tcl/Tk is included).
2. Install **Nmap** (nmap.org) and **Wireshark**, which includes TShark and Npcap. Add `C:\Program Files\Wireshark` to PATH.
3. In the project folder, run `py -m venv venv`, then `venv\Scripts\activate`, then `pip install -r requirements.txt`.
4. Run `python main.py`. Run the terminal *as Administrator* for Scapy sniffing.
5. Nikto, WhatWeb, Gobuster, Nuclei and theHarvester are Linux-first. Use WSL/Kali, or install the Go releases of Gobuster and Nuclei and set their paths in **Settings → Tools**.

### macOS

`brew install python-tk nmap wireshark nikto gobuster whatweb nuclei`, then follow the venv steps above.

### Windows quick start

1. Double-click **SETUP_AND_RUN.bat**. The first run installs everything (a few minutes), then your browser opens at http://127.0.0.1:5000.
2. Create the admin account on the first screen.
3. Install the security tools natively on Windows: in MiniSOC go to **Settings → Tools → Install missing tools**, or double-click **INSTALL_SECURITY_TOOLS.bat**. No admin rights and no WSL are needed. Everything is downloaded into `MiniSOC\tools`:
   * **Nuclei** and **Gobuster**: official Windows release zips (plus the Nuclei templates).
   * **Nikto**: runs with a portable Strawberry Perl in `tools\perl`.
   * **WhatWeb**: runs with Ruby 3.4, installed per-user into `tools\ruby`.
   * **theHarvester**: installed in its own Python environment in `tools\theHarvester`.
   * **Nmap** and **Wireshark/TShark** use their official installers (they need a capture driver) and are detected in Program Files.
   * **whois** and **dig** are replaced by built-in Python libraries (python-whois/RDAP and dnspython), shown as *Built-in*.

### Threat intelligence without API keys

The IOC Analyzer and the network monitors use free, keyless feeds that are downloaded automatically and refreshed every 6–12 hours: abuse.ch **Feodo Tracker** (botnet C2 IPs), **FireHOL Level 1**, the **Tor exit list**, abuse.ch **URLhaus**, **OpenPhish**, abuse.ch **MalwareBazaar** (recent SHA256), plus live **Shodan InternetDB** lookups for IPs. Their status is in **Settings → API Keys**. API keys for VirusTotal, AbuseIPDB, AlienVault OTX and abuse.ch are optional extras. Each key is personal to your own free account, so create the account, then paste your key into Settings → API Keys.

### Opening in VS Code (simplest)

Open the **MiniSOC** folder in VS Code, open **main.py**, and click **Run ▶** (top-right). On the first run, MiniSOC creates `venv`, installs all packages (a few minutes), then opens http://127.0.0.1:5000. Later runs start immediately. It also copies ready-made F5 run configurations from `vscode_config/` into `.vscode/`.

### Opening in VS Code (manual)

1. **File → Open Folder… → MiniSOC**.
2. Press `Ctrl+Shift+P`, choose *Python: Select Interpreter*, and pick `./venv`.
3. Open **Run and Debug** (`Ctrl+Shift+D`), choose **MiniSOC: Run (web)**, and press **F5**. A pre-launch task creates `venv` and installs `requirements.txt` if needed, then the server starts and the browser opens at http://127.0.0.1:5000. Stop it with the red square in the debug toolbar.

### Single-command launch

```bash
python main.py              # web UI at http://127.0.0.1:5000 (opens the browser)
python main.py --port 8080  # different port
python main.py --desktop    # desktop GUI instead
python main.py --check      # print library + tool status, no GUI
python main.py --demo-data  # analyse bundled demo logs & PCAP first (great for a viva demo)
```

---

## 5. Tool configuration

MiniSOC checks the **system PATH** for every tool at startup and every 6 hours. You can also re-check from **Settings → Tools**. For each tool, that page shows its status, version, path and OS-specific install commands.

| Tool | Binary | Used by | Notes |
|------|--------|---------|-------|
| Nmap | `nmap` | Nmap Scanner | Unprivileged users get `-sT` automatically. OS/UDP profiles need root and fall back with a warning. |
| TShark | `tshark` | Wireshark Analyzer | Non-root capture needs the `wireshark` group. Captures are written as classic pcap (`-F pcap`). Unsupported display fields are detected and removed automatically. |
| Nikto | `nikto` | Vuln Scanner | Uses `-maxtime` matched to the timeout, with a fallback for old versions. |
| Gobuster | `gobuster` | Vuln Scanner | v3 `dir` mode, with v2 fallback. Default wordlist is `assets/wordlists/common.txt`; on Kali you can use `/usr/share/wordlists/dirb/common.txt`. |
| WhatWeb | `whatweb` | Vuln Scanner / OSINT | Parses `--log-json` output. |
| Nuclei | `nuclei` | Vuln Scanner | Tries `-jsonl`/`-json` for compatibility with v2 and v3. Run `nuclei -update-templates` once. |
| theHarvester | `theHarvester` | OSINT | Free sources: `crtsh,hackertarget,rapiddns,duckduckgo`. |
| whois / dig | `whois`, `dig` | IOC / OSINT | Optional, because python-whois → RDAP and dnspython → socket fallbacks exist. |

If a tool is installed outside PATH, open **Settings → Tools**, select the tool, browse to the binary and click **Set path**.

### Threat-intelligence API keys (Settings → API Keys)

| Service | Free key | Used for |
|---------|----------|----------|
| VirusTotal | virustotal.com → profile → API key | IP, domain, URL, hash (free tier: 4 req/min) |
| AbuseIPDB | abuseipdb.com → Account → API | IP reputation |
| AlienVault OTX | otx.alienvault.com → Settings | pulses for all IOC types |
| abuse.ch | auth.abuse.ch | URLhaus (URL/domain) + MalwareBazaar (hash) |
| GeoLite2 (optional) | maxmind.com (free account) | path to `GeoLite2-City.mmdb` |

---

## 6. Suggested demo script (viva)

1. Run `python main.py --demo-data` and create the admin account. The dashboard fills with alerts and incidents from the demo logs and PCAP.
2. In **Log Monitoring**, click *Load demo logs*, then *Start*. Show the SSH brute force (203.0.113.45), SQLi/XSS/traversal attempts, the web shell and Windows event 1102.
3. In **Wireshark Analyzer**, click *Load demo PCAP*. Show the port scan, ICMP flood, DNS tunneling, ARP spoofing, port 4444 reverse shell and HTTP Basic auth. Then do a live capture of 30 seconds on your interface.
4. In **Nmap**, scan your own VM (for example Metasploitable at `192.168.56.x`) with *Service & Version Detection*. Exposed SMB/Telnet open an incident automatically.
5. In **Vulnerability Scanner**, scan `http://testphp.vulnweb.com`, a public test site, or your DVWA VM.
6. In **IOC Analyzer**, analyse `8.8.8.8` and a hash. Show the *Not configured* vs *confirmed* behaviour, then add a key and repeat.
7. In **Alerts & Incidents**, escalate alerts, add notes, and move an incident Investigating → Resolved.
8. In **Reports**, click *Generate PDF* and open it.

Public practice targets that allow scanning: `scanme.nmap.org` (Nmap only), `testphp.vulnweb.com`, and your own lab VMs (Metasploitable 2, DVWA, OWASP Juice Shop).

---

## 7. Testing

```bash
python -m unittest discover -s tests -v   # 22 backend tests (validators, analyzers, full scan pipelines,
                                          # DB, alert dedup/escalation, log monitor, report, timeouts)
python -m unittest tests.test_web         # web API end-to-end (auth, CSRF, every module, report, CSV)
python tests/gui_smoke.py                 # headless test that builds every desktop page and runs its main actions
```

`tests/fake_tools/` contains small emulators of nmap, nikto, gobuster, whatweb, nuclei, theHarvester and tshark. The tests put them on PATH so the full execute → parse → store → alert pipeline runs on any machine.

---

## 8. Troubleshooting

| Problem | Fix |
|---------|-----|
| Browser does not open | Go to http://127.0.0.1:5000 yourself. If the port is busy, run `python main.py --port 8080`. |
| "MiniSOC server is not reachable" in the browser | The server window/VS Code session was stopped. Start it again. |
| Want to open it from another PC | `python main.py --host 0.0.0.0` (only on a trusted lab network; login is still required). |
| `ModuleNotFoundError: tkinter` | `sudo apt install python3-tk` (Linux). On Windows/macOS, reinstall Python from python.org. |
| `externally-managed-environment` from pip | Use a venv (see Installation). |
| GUI looks plain / warning in status bar | CustomTkinter missing → `pip install customtkinter`. MiniSOC falls back to plain Tkinter. |
| "Scapy unavailable" | Install scapy and run as root (`sudo -E venv/bin/python main.py`) or Administrator with Npcap. The psutil monitor works without privileges. |
| TShark: "no interfaces" / permission denied | `sudo usermod -aG wireshark $USER`, then log out and in (or `sudo dpkg-reconfigure wireshark-common`). |
| Nmap OS detection silently becomes `-sV` | OS/UDP scans need root. Restart MiniSOC with sudo. |
| Tool shows "Missing" but is installed | It is not on PATH. Set a custom path in Settings → Tools, then *Re-check tools*. |
| Nuclei returns nothing | Run `nuclei -update-templates`, and loosen the severity filter to include `info`. |
| theHarvester error "invalid source" | Remove that source from the sources field; available sources differ between versions. |
| `/var/log/auth.log` permission denied | Run as root or `sudo usermod -aG adm $USER`. |
| IOC verdict "UNKNOWN" | Expected without API keys. Add them in Settings → API Keys. |
| WHOIS / crt.sh errors | These need internet access. Errors are shown as *unavailable*, not as results. |
| Database locked / corrupted | Close other instances. Restore from a *Backup database* copy, or delete `database/minisoc.db` (data loss). |
| Where are errors logged? | `logs/minisoc.log`, which also records scan authorizations. |
| Emoji/icons show as boxes | Font issue only. Install `fonts-dejavu` or `fonts-noto`. |

---

## 9. Viva quick facts

* **Why threads + a UI queue?** Tkinter is single-threaded. Workers post callables to a `queue.Queue`, and the main loop drains it every 50 ms.
* **Why subprocess lists?** `shell=False` means there is no shell to inject into, and validation stops `-flag` argument injection.
* **Alert de-duplication:** SHA-1 of category + IPs + description. A repeat within 10 minutes increments `count` instead of creating a new row.
* **Detection logic:** sliding-window counters (deque per source). Port scan = N distinct (dst, port) SYN probes in a time window. DNS tunneling = query length/label length/Shannon entropy plus unique-subdomain counts. ARP spoofing = IP→MAC mapping change.
* **Brute force:** N failed logins from one IP within the window → High; 4× the threshold → Critical.
