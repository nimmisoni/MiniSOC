"""End-to-end tests of the web API (Flask test client + fake Kali tools)."""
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
H = {"X-Requested-With": "MiniSOC"}


class TestWeb(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["PATH"] = f"{ROOT / 'tests' / 'fake_tools'}{os.pathsep}{os.environ['PATH']}"
        from core.controller import AppController
        from web.server import create_app
        cls.tmp = tempfile.mkdtemp()
        cls.c = AppController(db_path=Path(cls.tmp) / "web.db")
        cls.c.detect_tools()
        cls.app = create_app(cls.c)
        cls.cl = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        cls.c.shutdown()

    def post(self, url, body=None, code=200):
        r = self.cl.post(url, json=body or {}, headers=H)
        self.assertEqual(r.status_code, code, r.get_data(as_text=True))
        return r.get_json()

    def get(self, url):
        r = self.cl.get(url)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return r.get_json()["data"]

    def wait(self, job, timeout=30):
        end = time.time() + timeout
        while time.time() < end:
            v = self.get(f"/api/jobs/{job['id']}")
            if v["status"] != "running":
                self.assertEqual(v["status"], "done", v["error"])
                return v["result"]
            time.sleep(0.2)
        self.fail("job timeout")

    def test_flow(self):
        # static + auth
        self.assertEqual(self.cl.get("/").status_code, 200)
        self.assertEqual(self.cl.get("/static/app.js").status_code, 200)
        self.assertTrue(self.get("/api/me")["first_run"])
        self.assertEqual(self.cl.get("/api/dashboard").status_code, 401)
        self.assertEqual(self.cl.post("/api/setup", json={}).status_code, 403)          # CSRF header missing
        self.post("/api/setup", {"username": "admin", "password": "Password123", "password2": "Password123"})
        self.post("/api/setup", {"username": "x", "password": "Password123", "password2": "Password123"}, 403)
        self.post("/api/logout")
        self.post("/api/login", {"username": "admin", "password": "wrong"}, 401)
        self.post("/api/login", {"username": "admin", "password": "Password123"})
        ev = {(e["rule"], e["username"]) for e in self.get("/api/logs/events")}
        for rule in ("MiniSOC Account Created", "MiniSOC Logout", "MiniSOC Login Failed", "MiniSOC Login Success"):
            self.assertIn((rule, "admin"), ev)
        for _ in range(4):
            self.post("/api/login", {"username": "root", "password": "guess"}, 401)
        self.assertTrue(any(a["category"] == "Brute Force Attack" for a in self.c.db.query("SELECT * FROM alerts")))
        self.post("/api/login", {"username": "admin", "password": "Password123"})

        # nmap requires authorization confirmation
        r = self.post("/api/nmap/scan", {"target": "192.168.56.20"}, 400)
        self.assertIn("authorized", r["error"])
        self.post("/api/nmap/scan", {"target": "1.2.3.4; rm -rf /", "authorized": True}, 400)
        job = self.post("/api/nmap/scan", {"target": "192.168.56.20", "profile": "Service & Version Detection",
                                           "authorized": True})["data"]
        res = self.wait(job)
        self.assertEqual(res["status"], "Completed")
        rows = self.post("/api/nmap/classify", {"hosts": res["hosts"]})["data"]
        self.assertTrue(any(x["severity"] == "High" for x in rows))
        self.assertTrue(self.get(f"/api/scans/{res['scan_id']}")["result"]["hosts"])

        # scope enforcement
        self.post("/api/settings", {"authorized_scope": "10.0.0.0/8"})
        r = self.post("/api/nmap/scan", {"target": "192.168.56.20", "authorized": True}, 400)
        self.assertIn("OUTSIDE", r["error"])
        self.post("/api/settings", {"authorized_scope": ""})

        # web scan + findings
        job = self.post("/api/webscan", {"url": "http://target.lab", "tools": ["whatweb", "nikto", "gobuster", "nuclei"],
                                         "authorized": True,
                                         "wordlist": str(ROOT / "assets/wordlists/common.txt")})["data"]
        res = self.wait(job)
        self.assertEqual(len(res), 4)
        ids = ",".join(str(r["scan_id"]) for r in res)
        self.assertGreater(len(self.get(f"/api/findings?scans={ids}")), 10)

        # osint
        out = self.wait(self.post("/api/osint", {"domain": "example.com", "harvester": True})["data"])
        self.assertIn("info@example.com", out["emails"])

        # IOC
        out = self.wait(self.post("/api/ioc/analyze", {"values": ["10.1.1.1", "d41d8cd98f00b204e9800998ecf8427e"],
                                                       "whois": False})["data"])
        self.assertEqual(out[0]["risk_level"], "Info")
        self.assertEqual(out[1]["risk_level"], "Unknown")
        self.assertTrue(self.get("/api/ioc/history"))

        # pcap (fake tshark -> 2 packets) and upload path
        out = self.wait(self.post("/api/pcap/analyze", {"source": "sample"})["data"])
        self.assertEqual(out["engine"], "TShark")
        self.assertTrue(self.get("/api/tshark/info")["interfaces"])

        # logs
        self.assertTrue(self.get("/api/logs/state")["running"])          # always on, no Start button
        self.post("/api/logs/paths", {"path": str(ROOT / "assets" / "sample_logs")})
        end = time.time() + 15
        while time.time() < end and self.get("/api/logs/state")["counts"]["bruteforce"] == 0:
            time.sleep(0.3)
        st = self.get("/api/logs/state")
        self.assertTrue(st["running"])
        self.assertTrue(any(e["rule"] == "MiniSOC Login Success" for e in self.get("/api/dashboard")["recent_events"])
                        or self.get("/api/dashboard")["recent_events"])
        self.assertGreater(st["counts"]["bruteforce"], 0)
        self.assertTrue(self.get("/api/logs/events"))

        # network monitor (psutil)
        self.post("/api/network/start", {"engine": "psutil"})
        time.sleep(2.5)
        self.assertTrue(self.get("/api/network/status")["running"])
        self.post("/api/network/stop")
        self.assertIsInstance(self.get("/api/network/connections"), list)

        # alerts & incidents
        alerts = self.get("/api/alerts?severity=All&status=All")
        self.assertTrue(alerts)
        ids = [a["id"] for a in alerts[:2]]
        self.post("/api/alerts/status", {"ids": ids, "status": "Acknowledged"})
        inc = self.post("/api/alerts/escalate", {"ids": ids, "title": "Test incident", "severity": "High"})["data"]
        iid = inc["incident_id"]
        self.post(f"/api/incidents/{iid}/notes", {"note": "Investigating"})
        r = self.cl.put(f"/api/incidents/{iid}", json={"status": "Resolved"}, headers=H)
        self.assertEqual(r.status_code, 200)
        d = self.get(f"/api/incidents/{iid}")
        self.assertEqual(d["status"], "Resolved")
        self.assertGreaterEqual(len(d["notes"]), 3)

        # dashboard
        dash = self.get("/api/dashboard")
        self.assertGreater(dash["stats"]["total_alerts"], 0)

        # report + csv
        out = self.wait(self.post("/api/reports", {"title": "Web test", "period": "All time"})["data"], 60)
        self.assertTrue(Path(out["path"]).is_file())
        rid = self.get("/api/reports")[0]["id"]
        r = self.cl.get(f"/api/reports/{rid}/file")
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.data.startswith(b"%PDF"))
        r.close()
        r = self.cl.get("/api/export/Alerts")
        self.assertIn(b"severity", r.data[:300])
        r.close()
        Path(out["path"]).unlink(missing_ok=True)

        # settings / tools
        s = self.get("/api/settings")
        self.assertNotIn("web_secret_key", s["settings"])
        self.post("/api/settings", {"api_virustotal": "abcd1234efgh"})
        self.assertTrue(self.get("/api/settings")["settings"]["api_virustotal"].endswith("efgh"))
        self.assertNotIn("abcd", self.get("/api/settings")["settings"]["api_virustotal"])
        self.post("/api/settings", {"bruteforce_threshold": "abc"}, 400)
        self.assertTrue(self.get("/api/tools")["tools"])
        self.post("/api/account/password", {"old": "Password123", "new": "NewPassword1", "new2": "NewPassword1"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
