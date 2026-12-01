"""
Automated backend tests for MiniSOC.

Run from the project root:   python -m unittest discover -s tests -v

External Kali tools are emulated by small scripts in tests/fake_tools so the
parsers and the full scan pipeline (execute -> parse -> DB -> alerts) are
exercised even on machines without the real tools.
"""
from __future__ import annotations

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("MINISOC_NO_FEEDS", "1")
sys.path.insert(0, str(ROOT))
FAKE = ROOT / "tests" / "fake_tools"

from core import validators as V  # noqa: E402
from core.config import SAMPLE_LOGS_DIR, SAMPLE_PCAP_PATH  # noqa: E402
from core.log_analyzer import LogAnalyzer  # noqa: E402
from core.traffic_analyzer import TrafficAnalyzer  # noqa: E402
from integrations.pcap_parser import read_pcap  # noqa: E402


def make_controller(tmp: str, fake_tools: bool = True):
    from core.controller import AppController
    if fake_tools:
        os.environ["PATH"] = f"{FAKE}{os.pathsep}{os.environ.get('PATH', '')}"
    c = AppController(db_path=Path(tmp) / "test.db")
    c.db.create_user("tester", "password123", "admin")
    c.current_user = c.db.verify_user("tester", "password123")
    return c


class TestValidators(unittest.TestCase):
    def test_ioc_detection(self):
        self.assertEqual(V.detect_ioc_type("8.8.8.8"), "ip")
        self.assertEqual(V.detect_ioc_type("2001:db8::1"), "ip")
        self.assertEqual(V.detect_ioc_type("evil[.]com"), "domain")
        self.assertEqual(V.detect_ioc_type("hxxp://bad.example.org/x.exe"), "url")
        self.assertEqual(V.detect_ioc_type("d41d8cd98f00b204e9800998ecf8427e"), "md5")
        self.assertEqual(V.detect_ioc_type("da39a3ee5e6b4b0d3255bfef95601890afd80709"), "sha1")
        self.assertEqual(V.detect_ioc_type("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
                         "sha256")
        self.assertIsNone(V.detect_ioc_type("not an ioc!"))

    def test_scan_targets(self):
        self.assertEqual(V.validate_scan_target("192.168.1.0/24"), "192.168.1.0/24")
        self.assertEqual(V.validate_scan_target("10.0.0.1-50"), "10.0.0.1-50")
        for bad in ("-oN /tmp/x", "1.2.3.4; rm -rf /", "10.0.0.0/8", "$(id)", ""):
            with self.assertRaises(V.ValidationError):
                V.validate_scan_target(bad)

    def test_ports_urls_bpf(self):
        self.assertEqual(V.validate_ports("22, 80,443,1-1024"), "22,80,443,1-1024")
        with self.assertRaises(V.ValidationError):
            V.validate_ports("70000")
        self.assertEqual(V.validate_url_target("example.com"), "http://example.com")
        with self.assertRaises(V.ValidationError):
            V.validate_url_target("http://x.com/;id")
        self.assertEqual(V.validate_bpf("tcp port 80 and host 10.0.0.1"), "tcp port 80 and host 10.0.0.1")
        with self.assertRaises(V.ValidationError):
            V.validate_bpf("port 80; reboot")

    def test_scope(self):
        scope = ["192.168.56.0/24", "*.lab.local", "testphp.vulnweb.com"]
        self.assertTrue(V.target_in_scope("192.168.56.20", scope))
        self.assertTrue(V.target_in_scope("http://www.lab.local/x", scope))
        self.assertTrue(V.target_in_scope("192.168.56.0/25", scope))
        self.assertFalse(V.target_in_scope("8.8.8.8", scope))
        self.assertFalse(V.target_in_scope("evil.com", scope))


class TestAnalyzers(unittest.TestCase):
    def test_auth_log(self):
        f = LogAnalyzer(5, 300).analyze_file(str(SAMPLE_LOGS_DIR / "auth.log"))
        rules = {x.rule for x in f}
        self.assertIn("Brute Force Attack", rules)
        self.assertIn("SSH Root Login", rules)
        self.assertIn("New User Created", rules)
        self.assertIn("Sudo Not In Sudoers", rules)
        bf = [x for x in f if x.rule == "Brute Force Attack"]
        self.assertEqual(bf[0].src_ip, "203.0.113.45")

    def test_access_log(self):
        rules = {x.rule for x in LogAnalyzer(5, 300, 20).analyze_file(str(SAMPLE_LOGS_DIR / "access.log"))}
        for r in ("SQL Injection Attempt", "Cross-Site Scripting Attempt", "Path Traversal Attempt",
                  "Command Injection Attempt", "Security Scanner Detected", "Web Directory Brute Force",
                  "Web Shell Access", "Brute Force Attack"):
            self.assertIn(r, rules)

    def test_windows_log(self):
        rules = {x.rule for x in LogAnalyzer(5, 300).analyze_file(str(SAMPLE_LOGS_DIR / "windows_security.log"))}
        self.assertIn("Windows Audit Log Cleared (1102)", rules)
        self.assertIn("Brute Force Attack", rules)

    def test_pcap_detection(self):
        _, det = TrafficAnalyzer().analyze_packets(read_pcap(SAMPLE_PCAP_PATH))
        rules = {d.rule for d in det}
        for r in ("Port Scan", "ICMP Flood", "DNS Tunneling", "ARP Spoofing", "Suspicious Port",
                  "Cleartext Credentials"):
            self.assertIn(r, rules)


class TestPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.c = make_controller(cls.tmp)
        cls.c.detect_tools()

    @classmethod
    def tearDownClass(cls):
        cls.c.shutdown()

    def test_01_schema(self):
        tables = {r["name"] for r in self.c.db.query("SELECT name FROM sqlite_master WHERE type='table'")}
        for t in ("users", "network_events", "packet_captures", "scan_results", "vulnerability_findings",
                  "ioc_analysis", "alerts", "incidents", "monitored_logs", "reports", "settings"):
            self.assertIn(t, tables)

    def test_02_users(self):
        self.assertIsNone(self.c.db.verify_user("tester", "wrong"))
        self.assertTrue(self.c.db.change_password("tester", "password123", "newpassword1"))
        self.assertIsNotNone(self.c.db.verify_user("tester", "newpassword1"))

    def test_03_tool_detection(self):
        st = self.c.tools.status()
        self.assertTrue(st["nmap"].available)
        self.assertEqual(st["nmap"].version, "7.95")

    def test_04_nmap_pipeline(self):
        lines = []
        res = self.c.scans.run_nmap("192.168.56.20", "Service & Version Detection", "", "T4 (fast)", False, False,
                                    lines.append)
        self.assertEqual(res["status"], "Completed")
        self.assertEqual(len(res["hosts"]), 1)
        self.assertEqual(sum(1 for p in res["hosts"][0]["ports"] if p["state"] == "open"), 3)
        self.assertTrue(any("Discovered open port" in ln for ln in lines))
        f = self.c.db.list_findings(scan_id=res["scan_id"])
        self.assertEqual(len(f), 3)
        alerts = self.c.db.list_alerts(search="Exposed Service")
        self.assertGreaterEqual(len(alerts), 2)                # 445 and 23 are High
        self.assertGreaterEqual(len(self.c.db.list_incidents()), 1)  # auto escalation

    def test_05_web_pipeline(self):
        res = self.c.scans.run_web_scan("http://target.lab", ["whatweb", "nikto", "gobuster", "nuclei"],
                                        {"wordlist": str(ROOT / "assets/wordlists/common.txt")})
        by_tool = {r["tool"]: r for r in res}
        self.assertTrue(all(r["status"] == "Completed" for r in res), [r["summary"] for r in res])
        self.assertGreaterEqual(len(by_tool["nikto"]["findings"]), 4)
        self.assertEqual(len(by_tool["gobuster"]["findings"]), 4)
        sev = {f["title"]: f["severity"] for f in by_tool["gobuster"]["findings"]}
        self.assertEqual(sev["Discovered /.git/HEAD (HTTP 200)"], "High")
        self.assertEqual(by_tool["nuclei"]["findings"][0]["severity"], "High")
        self.assertTrue(any(t["plugin"] == "WordPress" for t in by_tool["whatweb"]["technologies"]))

    def test_06_osint(self):
        out = self.c.scans.run_osint("example.com", False, False, True, False, False, "crtsh")
        self.assertIn("info@example.com", out["emails"])
        self.assertIn("www.example.com", out["hosts"])

    def test_07_tshark(self):
        ifaces = self.c.tshark.list_interfaces()
        self.assertEqual(ifaces[0][0], "eth0")
        pkts, engine = self.c.tshark.read_pcap(str(SAMPLE_PCAP_PATH))
        self.assertEqual(engine, "TShark")
        self.assertEqual(pkts[0]["dport"], 4444)
        self.assertEqual(pkts[1]["app"], "DNS")

    def test_08_ioc(self):
        r = self.c.ioc.analyze("192.168.1.10", do_whois=False)
        self.assertEqual(r["risk_level"], "Info")
        self.assertFalse(r["confirmed_malicious"])
        r = self.c.ioc.analyze("d41d8cd98f00b204e9800998ecf8427e", do_whois=False)
        self.assertEqual(r["risk_level"], "Unknown")
        self.assertIn("no threat-intelligence", r["verdict"])
        self.assertTrue(all(s["status"] in ("not_configured", "error", "not_applicable") for s in r["sources"]))
        self.assertFalse(any(s["status"] == "clean" for s in r["sources"]))
        r = self.c.ioc.analyze("hxxp://203.0.113.9:8081/secure-login/update.exe", do_whois=False)
        self.assertEqual(r["type"], "url")
        self.assertFalse(r["confirmed_malicious"])
        self.assertGreaterEqual(r["risk_score"], 30)          # heuristics only
        self.assertIn("unconfirmed", r["verdict"])
        r = self.c.ioc.analyze("???")
        self.assertFalse(r["valid"])
        self.assertGreaterEqual(len(self.c.db.list_iocs()), 3)

    def test_09_log_monitor(self):
        p = Path(self.tmp) / "live.log"
        p.write_text("")
        self.c.db.add_monitored_log(str(p))
        mode = self.c.log_monitor.start()
        self.assertIn(mode, ("watchdog", "polling"))
        with open(p, "a") as fh:
            for i in range(6):
                fh.write(f"Nov 26 10:00:0{i} host sshd[1]: Failed password for root from 198.18.0.5 port 22 ssh2\n")
        deadline = time.time() + 10
        while time.time() < deadline and not self.c.db.list_log_events(search="198.18.0.5"):
            time.sleep(0.3)
        time.sleep(1.5)
        self.c.log_monitor.stop()
        ev = self.c.db.list_log_events(search="198.18.0.5")
        self.assertTrue(any(e["rule"] == "Brute Force Attack" for e in ev), ev)
        counts = self.c.log_monitor.analyze_file_once(str(SAMPLE_LOGS_DIR / "access.log"))
        self.assertGreater(counts["findings"], 10)

    def test_10_alert_dedup_and_incidents(self):
        a1 = self.c.alerts.raise_alert("Medium", "Test", "duplicate alert", "unit", src_ip="1.1.1.1")
        a2 = self.c.alerts.raise_alert("Medium", "Test", "duplicate alert", "unit", src_ip="1.1.1.1")
        self.assertEqual(a1, a2)
        self.assertEqual(self.c.db.get_alert(a1)["count"], 2)
        inc = self.c.alerts.escalate_alerts([a1], "Manual incident", "High", "desc", "tester")
        self.c.db.add_incident_note(inc, "tester", "Investigating source host")
        self.c.db.update_incident(inc, status="Investigating")
        self.c.db.update_incident(inc, status="Resolved")
        i = self.c.db.get_incident(inc)
        self.assertEqual(i["status"], "Resolved")
        self.assertIsNotNone(i["resolved_at"])
        self.assertEqual(len(self.c.db.alerts_for_incident(inc)), 1)

    def test_11_network_monitor_psutil(self):
        engine = self.c.network.start(prefer_scapy=False)
        self.assertEqual(engine, "psutil")
        time.sleep(2.5)
        snap = self.c.network.snapshot()
        self.c.network.stop()
        self.assertEqual(snap["engine"], "psutil")
        self.assertFalse(self.c.network.running)

    def test_12_report(self):
        from core.report_generator import SECTIONS, ReportGenerator
        rg = ReportGenerator(self.c.db)
        path, summary = rg.generate("Unit Test Report", "All time", SECTIONS, "tester", self.c.user_id,
                                    output_dir=Path(self.tmp))
        self.assertTrue(Path(path).is_file())
        self.assertGreater(Path(path).stat().st_size, 5000)
        self.assertEqual(len(self.c.db.list_reports()), 1)
        n = rg.export_csv("Alerts", str(Path(self.tmp) / "alerts.csv"))
        self.assertGreater(n, 0)

    def test_13_missing_tool(self):
        from core.tool_manager import ToolNotAvailable
        self.c.db.set_setting("tool_path_nmap", "/nonexistent/nmap")
        old = os.environ["PATH"]
        os.environ["PATH"] = "/usr/bin:/bin"
        try:
            self.c.tools.detect("nmap")
            with self.assertRaises(ToolNotAvailable) as ctx:
                self.c.scans.run_nmap("127.0.0.1", "Quick Scan (top 100 TCP)", "", "T3 (normal)", False, False)
            self.assertIn("apt install", str(ctx.exception))
        finally:
            os.environ["PATH"] = old
            self.c.tools.detect("nmap")

    def test_14_timeout_and_cancel(self):
        import threading
        from core import tool_manager
        tool_manager.TOOLS["sleeper"] = {"binaries": ["sleep"], "version_args": ["--version"], "module": "test",
                                         "description": "", "install": {}}
        ev = threading.Event()
        threading.Timer(0.5, ev.set).start()
        t0 = time.time()
        res = self.c.tools.run("sleeper", ["30"], timeout=60, cancel_event=ev)
        self.assertTrue(res.cancelled)
        self.assertLess(time.time() - t0, 8)
        t0 = time.time()
        res = self.c.tools.run("sleeper", ["30"], timeout=1)
        self.assertTrue(res.timed_out)
        self.assertLess(time.time() - t0, 8)
        del tool_manager.TOOLS["sleeper"]


class TestWSL(unittest.TestCase):
    def test_wsl_tools(self):
        from core import tool_manager as tm
        self.assertEqual(tm.win_to_wsl_path(r"C:\Users\a\b.xml"), "/mnt/c/Users/a/b.xml")
        self.assertEqual(tm.win_to_wsl_path(r"--log-json=D:\x.json"), "--log-json=/mnt/d/x.json")
        old_path = os.environ["PATH"]
        os.environ["PATH"] = f"{ROOT / 'tests' / 'fake_wsl'}{os.pathsep}/usr/bin:/bin"
        os.environ["MINISOC_ENABLE_WSL"] = "1"
        try:
            m = tm.ToolManager()
            st = m.detect_all()
            self.assertTrue(st["nikto"].path.startswith("wsl:"), st["nikto"].path)
            self.assertEqual(st["nikto"].version, "2.5.0")
            res = m.run("gobuster", ["dir", "-u", "http://x", "-w", "C:\\w.txt"], timeout=30)
            self.assertIn("/admin", res.stdout)
            self.assertIn("/mnt/c/w.txt", res.command_str)
        finally:
            os.environ["PATH"] = old_path
            os.environ.pop("MINISOC_ENABLE_WSL", None)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestReset(unittest.TestCase):
    def test_reset_keeps_users(self):
        import tempfile
        from core.database import Database
        db = Database(Path(tempfile.mkdtemp()) / "r.db")
        db.create_user("bob", "Password123", "admin")
        db.add_log_event("X", "Low", "m")
        db.reset_data()
        self.assertEqual(db.scalar("SELECT COUNT(*) FROM log_events"), 0)
        self.assertEqual(db.user_count(), 1)
