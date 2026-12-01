"""Tests for the Windows tool installer helpers, tools-dir detection and keyless threat feeds."""
from __future__ import annotations

import io
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["MINISOC_NO_FEEDS"] = "1"

from core import tool_installer as ti  # noqa: E402
from core import tool_manager as tm  # noqa: E402
from integrations.intel_feeds import IntelFeeds  # noqa: E402

FEED_TEXT = {
    "feodotracker": "# Feodo\n# DstIP\n203.0.113.66\n198.51.100.9\n# END 2 entries\n",
    "firehol": "# firehol\n192.0.2.0/24\n100.64.0.0/10\n",
    "torbulkexitlist": "185.220.101.1\n",
    "urlhaus-filter": "! Title: URLhaus\nevil.example.com/bad.exe\n||203.0.113.5/x.sh^$all\nbadhost.example.org\n",
    "ipsum": "# IPsum\n198.18.5.5\t7\n198.18.5.6\t1\n",
    "openphish": "https://login-paypal.example.net/verify\n",
}


def fake_fetch(url: str) -> str:
    if "torproject" in url:
        raise OSError("SSL error")          # first mirror fails -> second mirror is used
    if "Tor-IP-Addresses" in url:
        return FEED_TEXT["torbulkexitlist"]
    for k, v in FEED_TEXT.items():
        if k in url:
            return v
    raise OSError("offline")


class TestFeeds(unittest.TestCase):
    def setUp(self):
        self.f = IntelFeeds(Path(tempfile.mkdtemp()), fetcher=fake_fetch)
        self.res = self.f.update(force=True)

    def test_update_and_status(self):
        self.assertTrue(all(v == "updated" for v in self.res.values()), self.res)
        st = {r["key"]: r for r in self.f.status()}
        self.assertEqual(st["feodo"]["entries"], 2)

    def test_lookups(self):
        r = {s.source: s.status for s in self.f.check_ip("203.0.113.66")}
        self.assertEqual(r["Feodo Tracker"], "malicious")
        r = {s.source: s.status for s in self.f.check_ip("192.0.2.77")}
        self.assertEqual(r["FireHOL Level1"], "malicious")
        self.assertEqual(r["Feodo Tracker"], "not_found")
        r = {s.source: s.status for s in self.f.check_ip("185.220.101.1")}
        self.assertEqual(r["Tor exit list"], "suspicious")
        r = {s.source: s.status for s in self.f.check_url("http://evil.example.com/bad.exe")}
        self.assertEqual(r["URLhaus"], "malicious")
        r = {s.source: s.status for s in self.f.check_url("http://evil.example.com/other")}
        self.assertEqual(r["URLhaus"], "suspicious")
        r = {s.source: s.status for s in self.f.check_domain("login-paypal.example.net")}
        self.assertEqual(r["OpenPhish"], "malicious")
        r = {s.source: s.status for s in self.f.check_domain("badhost.example.org")}
        self.assertEqual(r["URLhaus"], "malicious")
        r = {s.source: s.status for s in self.f.check_ip("198.18.5.5")}
        self.assertEqual(r["IPsum"], "malicious")
        r = {s.source: s.status for s in self.f.check_ip("198.18.5.6")}
        self.assertEqual(r["IPsum"], "suspicious")
        self.assertEqual(self.f.check_hash("a" * 64)[0].status, "not_configured")
        self.assertIn("198.18.5.5", self.f.ip_watchlist())
        self.assertIn("203.0.113.66", self.f.ip_watchlist())

    def test_offline_is_error_not_clean(self):
        f = IntelFeeds(Path(tempfile.mkdtemp()), fetcher=lambda u: (_ for _ in ()).throw(OSError("down")))
        f.update(force=True)
        self.assertTrue(all(s.status == "error" for s in f.check_ip("8.8.8.8")))


class TestInstallerHelpers(unittest.TestCase):
    def test_pickers(self):
        rel = {"tag_name": "v3.11.1", "assets": [
            {"name": "nuclei_3.11.1_linux_amd64.zip", "browser_download_url": "u1"},
            {"name": "nuclei_3.11.1_windows_amd64.zip", "browser_download_url": "u2"}]}
        self.assertEqual(ti.pick_asset(rel, r"_windows_amd64\.zip$")[1], "u2")
        perl = [{"archname": "MSWin32-x64-multi-thread", "version": "5.40.5.1",
                 "edition": {"portable": {"url": "https://x/strawberry-perl-5.40.5.1-64bit-portable.zip"}}}]
        self.assertTrue(ti.pick_perl(perl)[1].endswith("portable.zip"))
        rubies = [{"tag_name": "RubyInstaller-4.0.7-2", "assets": []},
                  {"tag_name": "RubyInstaller-3.4.13-1", "assets": [
                      {"name": "rubyinstaller-3.4.13-1-x64.7z", "browser_download_url": "a"},
                      {"name": "rubyinstaller-3.4.13-1-x64.exe", "browser_download_url": "b"}]}]
        self.assertEqual(ti.pick_ruby(rubies), ("RubyInstaller-3.4.13-1", "b"))

    def test_zip_slip(self):
        d = Path(tempfile.mkdtemp())
        z = d / "evil.zip"
        with zipfile.ZipFile(z, "w") as zf:
            zf.writestr("../escape.txt", "x")
        with self.assertRaises(ti.InstallError):
            ti.safe_extract(z, d / "out")

    def test_install_flow_with_fake_downloads(self):
        tmp = Path(tempfile.mkdtemp())
        old = (ti.TOOLS_DIR, tm.TOOLS_DIR)
        ti.TOOLS_DIR = tm.TOOLS_DIR = tmp / "tools"
        os.environ["MINISOC_INSTALLER_ANY_OS"] = "1"

        def mkzip(files: dict) -> bytes:
            b = io.BytesIO()
            with zipfile.ZipFile(b, "w") as zf:
                for n, c in files.items():
                    zf.writestr(n, c)
            return b.getvalue()

        script = "#!/bin/sh\necho 'gobuster v3.8.2'\n"
        payload = mkzip({"gobuster": script, "LICENSE": "x"})

        def download(url, dest):
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(payload)
            return dest
        try:
            m = tm.ToolManager()
            inst = ti.ToolInstaller(m, say=lambda s: None, download=download,
                                    http_get_json=lambda u: {"tag_name": "v3.8.2", "assets": [
                                        {"name": "gobuster_Windows_x86_64.zip", "browser_download_url": "u"}]})
            old_path = os.environ["PATH"]
            os.environ["PATH"] = "/usr/bin:/bin"
            inst.install_gobuster()
            exe = ti.TOOLS_DIR / "gobuster" / "gobuster"
            exe.chmod(0o755)
            self.assertEqual(m.find_binary("gobuster"), str(exe))
            self.assertTrue(m.detect("gobuster").available)
            os.environ["PATH"] = old_path
        finally:
            ti.TOOLS_DIR, tm.TOOLS_DIR = old
            os.environ.pop("MINISOC_INSTALLER_ANY_OS", None)

    def test_perl_script_command_and_builtin(self):
        m = tm.ToolManager()
        cmd = m._command("/x/tools/nikto/nikto-master/program/nikto.pl", ["-h", "a"])
        self.assertTrue(cmd[0].endswith("perl") or cmd[0].endswith("perl.exe"))
        self.assertEqual(cmd[1:], ["/x/tools/nikto/nikto-master/program/nikto.pl", "-h", "a"])
        old_path = os.environ["PATH"]
        os.environ["PATH"] = "/nonexistent"
        try:
            info = m.detect("whois")
        finally:
            os.environ["PATH"] = old_path
        if not info.available:
            self.assertTrue(info.builtin)          # requests (RDAP) is always present
            self.assertTrue(info.usable)


if __name__ == "__main__":
    unittest.main(verbosity=2)


class TestWhatsAppNotifier(unittest.TestCase):
    def setUp(self):
        import tempfile
        from core.database import Database
        from core.notifier import WhatsAppNotifier
        self.db = Database(Path(tempfile.mkdtemp()) / "n.db")
        self.n = WhatsAppNotifier(self.db, cooldown_seconds=300)

    def test_phone(self):
        from core.notifier import normalize_phone, NotifyError
        self.assertEqual(normalize_phone("+91 98765 43210"), "+919876543210")
        self.assertEqual(normalize_phone("0091-9876543210"), "+919876543210")
        with self.assertRaises(NotifyError):
            normalize_phone("12345")

    def test_callmebot_and_twilio(self):
        from unittest import mock
        from core.notifier import NotifyError
        self.db.set_setting("notify_phone", "+919876543210")
        self.db.set_setting("notify_callmebot_key", "123456")
        ok = mock.Mock(status_code=200, text="<p>Message queued. You will receive it in a few seconds.</p>")
        with mock.patch("requests.get", return_value=ok) as g:
            self.assertIn("CallMeBot", self.n.send("hi"))
            self.assertEqual(g.call_args.kwargs["params"]["phone"], "+919876543210")
        bad = mock.Mock(status_code=200, text="<b>APIKey is invalid.</b>")
        with mock.patch("requests.get", return_value=bad), self.assertRaises(NotifyError):
            self.n.send("hi")
        self.db.set_setting("notify_provider", "twilio")
        self.db.set_setting("notify_twilio_sid", "ACx")
        self.db.set_setting("notify_twilio_token", "tok")
        resp = mock.Mock(status_code=201)
        resp.json.return_value = {"status": "queued"}
        with mock.patch("requests.post", return_value=resp) as p:
            self.assertIn("Twilio", self.n.send("hi"))
            self.assertEqual(p.call_args.kwargs["data"]["To"], "whatsapp:+919876543210")

    def test_async_cooldown_and_disabled(self):
        from unittest import mock
        with mock.patch.object(self.n, "send", return_value="x"):
            self.assertFalse(self.n.send_async("t", key="a"))          # disabled by default
            self.db.set_setting("notify_whatsapp", "1")
            self.assertTrue(self.n.send_async("t", key="a"))
            self.assertFalse(self.n.send_async("t", key="a"))          # within cooldown
            self.assertTrue(self.n.send_async("t", key="b"))


class TestTwilioTemplate(unittest.TestCase):
    def test_content_sid(self):
        import json, tempfile
        from unittest import mock
        from core.database import Database
        from core.notifier import WhatsAppNotifier
        db = Database(Path(tempfile.mkdtemp()) / "t.db")
        for k, v in {"notify_phone": "+919876543210", "notify_provider": "twilio", "notify_twilio_sid": "ACx",
                     "notify_twilio_token": "tok", "notify_twilio_from": "whatsapp:+17372508034",
                     "notify_twilio_content_sid": "HX" + "a" * 32}.items():
            db.set_setting(k, v)
        n = WhatsAppNotifier(db)
        tmpl = mock.Mock(status_code=200)
        tmpl.json.return_value = {"variables": {"1": "x", "2": "y"}}
        resp = mock.Mock(status_code=201)
        resp.json.return_value = {"status": "queued"}
        with mock.patch("requests.get", return_value=tmpl), mock.patch("requests.post", return_value=resp) as p:
            n.send("\U0001F6A8 *MiniSOC alert: brute force*\n3 failed sign-ins\nFrom IP: 1.2.3.4")
        data = p.call_args.kwargs["data"]
        self.assertEqual(data["ContentSid"], "HX" + "a" * 32)
        self.assertNotIn("Body", data)
        v = json.loads(data["ContentVariables"])
        self.assertEqual(set(v), {"1", "2"})
        self.assertIn("MiniSOC alert", v["1"])
        self.assertIn("1.2.3.4", v["2"])


class TestTwilioAutoTemplate(unittest.TestCase):
    def test_creates_template_on_21654(self):
        import json, tempfile
        from unittest import mock
        from core.database import Database
        from core.notifier import WhatsAppNotifier
        db = Database(Path(tempfile.mkdtemp()) / "t.db")
        for k, v in {"notify_phone": "+919876543210", "notify_provider": "twilio", "notify_twilio_sid": "ACx",
                     "notify_twilio_token": "tok", "notify_twilio_from": "whatsapp:+17372508034"}.items():
            db.set_setting(k, v)
        n = WhatsAppNotifier(db)
        refused = mock.Mock(status_code=400, text='{"code": 21654, "message": "ContentSid Required"}')
        refused.json.return_value = {"code": 21654, "message": "ContentSid Required"}
        created = mock.Mock(status_code=201)
        created.json.return_value = {"sid": "HX" + "b" * 32}
        sent = mock.Mock(status_code=201)
        sent.json.return_value = {"status": "queued"}
        with mock.patch("requests.post", side_effect=[refused, created, sent]) as p:
            self.assertIn("Twilio", n.send("\U0001F6A8 *Alert*\nline two"))
        last = p.call_args_list[-1].kwargs["data"]
        self.assertEqual(last["ContentSid"], "HX" + "b" * 32)
        self.assertEqual(json.loads(last["ContentVariables"]), {"1": "\U0001F6A8 Alert | line two"})
        self.assertEqual(db.get_setting("notify_twilio_content_sid"), "HX" + "b" * 32)


class TestTelegram(unittest.TestCase):
    def test_links_chat_and_sends(self):
        import tempfile
        from unittest import mock
        from core.database import Database
        from core.notifier import WhatsAppNotifier, NotifyError
        db = Database(Path(tempfile.mkdtemp()) / "tg.db")
        db.set_setting("notify_provider", "telegram")
        db.set_setting("notify_telegram_token", "123456789:" + "A" * 35)
        n = WhatsAppNotifier(db)
        upd = mock.Mock(status_code=200, headers={"content-type": "application/json"})
        upd.json.return_value = {"ok": True, "result": [
            {"message": {"chat": {"id": 555, "type": "private", "first_name": "Nimmi"}, "text": "/start"}}]}
        sent = mock.Mock(status_code=200, headers={"content-type": "application/json"})
        sent.json.return_value = {"ok": True}
        with mock.patch("requests.get", return_value=upd), mock.patch("requests.post", return_value=sent) as p:
            self.assertIn("Telegram", n.send("*Alert*"))
        self.assertEqual(p.call_args.kwargs["data"]["chat_id"], "555")
        self.assertEqual(p.call_args.kwargs["data"]["text"], "Alert")
        self.assertEqual(db.get_setting("notify_telegram_chat_id"), "555")
        db.set_setting("notify_telegram_chat_id", "")
        empty = mock.Mock(status_code=200, headers={"content-type": "application/json"})
        empty.json.return_value = {"ok": True, "result": []}
        with mock.patch("requests.get", return_value=empty), self.assertRaises(NotifyError):
            n.send("x")


class TestTelegramForgiving(unittest.TestCase):
    def test_extra_text_and_link(self):
        import tempfile
        from unittest import mock
        from core.database import Database
        from core.notifier import WhatsAppNotifier
        db = Database(Path(tempfile.mkdtemp()) / "tg2.db")
        tok = "123456789:" + "B" * 35
        db.set_setting("notify_provider", "telegram")
        db.set_setting("notify_telegram_token", "Use this token to access the HTTP API: " + tok + " Keep it secure")
        db.set_setting("notify_telegram_chat_id", "t.me/Mini_SOC_project_bot")
        upd = mock.Mock(status_code=200, headers={"content-type": "application/json"})
        upd.json.return_value = {"ok": True, "result": [{"message": {"chat": {"id": 77, "type": "private"}}}]}
        sent = mock.Mock(status_code=200, headers={"content-type": "application/json"})
        sent.json.return_value = {"ok": True}
        with mock.patch("requests.get", return_value=upd) as g, mock.patch("requests.post", return_value=sent):
            WhatsAppNotifier(db).send("x")
        self.assertIn(tok, g.call_args.args[0])
        self.assertEqual(db.get_setting("notify_telegram_chat_id"), "77")
