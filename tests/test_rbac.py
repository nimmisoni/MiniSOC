"""Role-based access control: every endpoint is mapped, and each role gets exactly its permissions."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault("MINISOC_NO_FEEDS", "1")
sys.path.insert(0, str(ROOT))
H = {"X-Requested-With": "MiniSOC"}
PUBLIC = {"index", "static", "static_files", "me", "setup", "login", "logout"}


class TestRBAC(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from core.controller import AppController
        from web.server import create_app
        cls.c = AppController(db_path=Path(tempfile.mkdtemp()) / "rbac.db")
        cls.app = create_app(cls.c)
        db = cls.c.db
        db.create_user("boss", "Password123", "admin")
        db.create_user("ana", "Password123", "analyst")
        db.create_user("vic", "Password123", "viewer")

    @classmethod
    def tearDownClass(cls):
        cls.c.shutdown()

    def client(self, user):
        cl = self.app.test_client()
        r = cl.post("/api/login", json={"username": user, "password": "Password123"}, headers=H)
        self.assertEqual(r.status_code, 200, r.get_data(as_text=True))
        return cl

    def call(self, cl, method, url, body=None):
        return getattr(cl, method)(url, json=body or {}, headers=H).status_code

    def test_every_endpoint_is_mapped(self):
        from core import rbac
        missing = [r.endpoint for r in self.app.url_map.iter_rules()
                   if r.endpoint not in PUBLIC and r.endpoint not in rbac.ENDPOINT_PERMISSION]
        self.assertEqual(missing, [], "endpoints without an RBAC permission")

    def test_me_reports_permissions(self):
        me = self.client("vic").get("/api/me").get_json()["data"]["user"]
        self.assertEqual(me["role"], "viewer")
        self.assertEqual(me["permissions"], ["view"])

    def test_viewer_is_read_only(self):
        cl = self.client("vic")
        for url in ("/api/dashboard", "/api/alerts", "/api/incidents", "/api/scans", "/api/reports",
                    "/api/logs/events", "/api/settings"):
            self.assertEqual(self.call(cl, "get", url), 200, url)
        self.assertTrue(cl.get("/api/settings").get_json()["data"]["limited"])
        for method, url in (("post", "/api/nmap/scan"), ("post", "/api/ioc/analyze"), ("post", "/api/webscan"),
                            ("post", "/api/alerts/status"), ("post", "/api/incidents"), ("post", "/api/reports"),
                            ("post", "/api/logs/paths"), ("post", "/api/alerts/delete"), ("post", "/api/settings"),
                            ("get", "/api/users"), ("post", "/api/users")):
            self.assertEqual(self.call(cl, method, url), 403, url)
        denied = self.c.db.query("SELECT * FROM log_events WHERE rule = 'MiniSOC Access Denied' AND username='vic'")
        self.assertTrue(denied)

    def test_analyst_works_but_cannot_delete_or_administer(self):
        cl = self.client("ana")
        iid = cl.post("/api/incidents", json={"title": "Phishing report", "severity": "Medium"},
                      headers=H).get_json()["data"]["id"]
        self.assertEqual(self.call(cl, "post", f"/api/incidents/{iid}/notes", {"note": "checking"}), 200)
        self.assertEqual(self.call(cl, "delete", f"/api/incidents/{iid}"), 403)
        self.assertEqual(self.call(cl, "post", "/api/alerts/delete", {"ids": []}), 403)
        self.assertEqual(self.call(cl, "post", "/api/settings", {"analyst_name": "x"}), 403)
        self.assertEqual(self.call(cl, "post", "/api/database/backup"), 403)
        self.assertEqual(self.call(cl, "get", "/api/users"), 403)
        self.assertFalse(cl.get("/api/settings").get_json()["data"]["users"])

    def test_admin_user_management_and_guards(self):
        cl = self.client("boss")
        self.assertEqual(self.call(cl, "post", "/api/users", {"username": "temp", "password": "Password123",
                                                               "role": "viewer"}), 200)
        self.assertEqual(self.call(cl, "post", "/api/users", {"username": "temp2", "password": "Password123",
                                                               "role": "superuser"}), 400)
        users = {u["username"]: u for u in cl.get("/api/users").get_json()["data"]["users"]}
        me_id, temp_id = users["boss"]["id"], users["temp"]["id"]
        # cannot change/delete yourself; the last admin is protected
        self.assertEqual(self.call(cl, "put", f"/api/users/{me_id}", {"role": "viewer"}), 400)
        self.assertEqual(self.call(cl, "delete", f"/api/users/{me_id}"), 400)
        # promote temp to analyst: takes effect on its next request
        tcl = self.client("temp")
        self.assertEqual(self.call(tcl, "post", "/api/incidents", {"title": "x"}), 403)
        self.assertEqual(self.call(cl, "put", f"/api/users/{temp_id}", {"role": "analyst"}), 200)
        self.assertEqual(self.call(tcl, "post", "/api/incidents", {"title": "x"}), 200)
        # disable: existing session is cut off and sign-in is refused
        self.assertEqual(self.call(cl, "put", f"/api/users/{temp_id}", {"disabled": True}), 200)
        self.assertEqual(self.call(tcl, "get", "/api/dashboard"), 401)
        r = self.app.test_client().post("/api/login", json={"username": "temp", "password": "Password123"}, headers=H)
        self.assertEqual(r.status_code, 401)
        # reset password, enable, delete
        self.assertEqual(self.call(cl, "put", f"/api/users/{temp_id}", {"disabled": False, "password": "NewPass1234"}), 200)
        r = self.app.test_client().post("/api/login", json={"username": "temp", "password": "NewPass1234"}, headers=H)
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.call(cl, "delete", f"/api/users/{temp_id}"), 200)
        rules = {e["rule"] for e in self.c.db.query("SELECT rule FROM log_events")}
        for rule in ("MiniSOC User Created", "MiniSOC Role Changed", "MiniSOC User Disabled", "MiniSOC Password Reset",
                     "MiniSOC User Deleted", "MiniSOC Login Blocked"):
            self.assertIn(rule, rules)

    def test_last_admin_cannot_be_demoted_by_another_admin(self):
        db = self.c.db
        db.create_user("boss2", "Password123", "admin")
        cl = self.client("boss2")
        boss_id = db.query_one("SELECT id FROM users WHERE username='boss'")["id"]
        b2 = db.query_one("SELECT id FROM users WHERE username='boss2'")["id"]
        self.assertEqual(self.call(cl, "put", f"/api/users/{boss_id}", {"role": "analyst"}), 200)   # boss2 remains
        cl1 = self.client("boss2")
        self.assertEqual(self.call(cl1, "put", f"/api/users/{b2}", {"role": "viewer"}), 400)       # self
        db.update_user(boss_id, role="admin")


if __name__ == "__main__":
    unittest.main()
