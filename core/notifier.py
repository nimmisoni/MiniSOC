"""Alert notifications for MiniSOC: Telegram bot, or WhatsApp via CallMeBot / Twilio.

Settings (Settings > Notifications):
  notify_whatsapp       "1" to enable
  notify_provider       "callmebot" | "twilio"
  notify_phone          your WhatsApp number with country code, e.g. +919876543210
  notify_callmebot_key  CallMeBot API key (CallMeBot provider)
  notify_twilio_sid / notify_twilio_token / notify_twilio_from   (Twilio provider)
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time

log = logging.getLogger("minisoc.notify")

CALLMEBOT_URL = "https://api.callmebot.com/whatsapp.php"
TWILIO_URL = "https://api.twilio.com/2010-04-01/Accounts/{sid}/Messages.json"


class NotifyError(Exception):
    pass


def normalize_phone(phone: str) -> str:
    p = re.sub(r"[\s\-()]", "", phone or "")
    if p.startswith("00"):
        p = "+" + p[2:]
    if p and not p.startswith("+"):
        p = "+" + p
    if not re.fullmatch(r"\+\d{8,15}", p):
        raise NotifyError("WhatsApp number must include the country code, e.g. +919876543210")
    return p


class WhatsAppNotifier:
    def __init__(self, db, cooldown_seconds: int = 300):
        self.db = db
        self.cooldown = cooldown_seconds
        self._last: dict[str, float] = {}
        self._lock = threading.Lock()

    def _s(self, key: str) -> str:
        return str(self.db.get_setting(key, "") or "").strip()

    def enabled(self) -> bool:
        return self._s("notify_whatsapp") == "1"

    # ------------------------------------------------------------------ send
    def send(self, text: str) -> str:
        """Send one WhatsApp message now. Returns a short status; raises NotifyError on failure."""
        import requests

        provider = self._s("notify_provider") or "callmebot"
        if provider == "telegram":
            return self._send_telegram(text)
        phone = normalize_phone(self._s("notify_phone"))
        if provider == "twilio":
            sid, token = self._s("notify_twilio_sid"), self._s("notify_twilio_token")
            sender = self._s("notify_twilio_from") or "whatsapp:+14155238886"
            if not sid or not token:
                raise NotifyError("Enter your Twilio Account SID and Auth Token")
            if not sender.startswith("whatsapp:"):
                sender = "whatsapp:" + sender
            content_sid = self._s("notify_twilio_content_sid")
            if content_sid and not re.fullmatch(r"HX[0-9a-fA-F]{32}", content_sid):
                raise NotifyError("Template Content SID must look like HX followed by 32 letters/digits")
            r = self._twilio_post(sid, token, sender, phone, text, content_sid)
            if r.status_code not in (200, 201) and not content_sid and "21654" in r.text:
                # Trial senders accept only Content templates: create MiniSOC's own template once and use it.
                content_sid = self._create_template(sid, token)
                self.db.set_setting("notify_twilio_content_sid", content_sid)
                log.info("Created Twilio content template %s for MiniSOC alerts", content_sid)
                r = self._twilio_post(sid, token, sender, phone, text, content_sid)
            if r.status_code in (200, 201):
                return "Sent via Twilio (status: %s)" % r.json().get("status", "queued")
            try:
                j = r.json()
                msg = f"{j.get('message', r.text)} (code {j.get('code')})"
            except ValueError:
                msg = r.text[:200]
            if "21654" in msg:
                msg += (" - your Twilio trial number only sends templates: put a template's Content SID (HX...) "
                        "in 'Template Content SID' (Settings > Notifications)")
            if "63016" in msg:
                msg += " - send any message to the Twilio sandbox number in WhatsApp, then try again"
            raise NotifyError("Twilio refused the message: " + msg)
        key = self._s("notify_callmebot_key")
        if not key:
            raise NotifyError("Enter your CallMeBot API key")
        r = requests.get(CALLMEBOT_URL, params={"phone": phone, "text": text, "apikey": key}, timeout=30)
        body = re.sub(r"<[^>]+>", " ", r.text)
        body = re.sub(r"\s+", " ", body).strip()
        if r.status_code != 200 or re.search(r"error|invalid|not (?:valid|activated)", body, re.I):
            raise NotifyError("CallMeBot refused the message: " + (body[:200] or f"HTTP {r.status_code}"))
        return "Sent via CallMeBot"

    # ------------------------------------------------------------ telegram
    def _send_telegram(self, text: str) -> str:
        import requests
        raw = self._s("notify_telegram_token")
        m = re.search(r"\d{5,}:[A-Za-z0-9_-]{30,}", raw)      # also works if extra text was pasted around it
        if not m:
            raise NotifyError("The saved bot token is not right. Clear the 'Telegram bot token' box and paste ONLY "
                              "the token from @BotFather (numbers, a colon, then letters - e.g. 123456789:AAH...). "
                              "Not the t.me link.")
        token = m.group(0)
        api = f"https://api.telegram.org/bot{token}/"
        chat = self._s("notify_telegram_chat_id")
        if chat and not re.fullmatch(r"-?\d+", chat):           # e.g. a t.me link typed here: find the chat instead
            chat = ""
            self.db.set_setting("notify_telegram_chat_id", "")
        if not chat:
            r = requests.get(api + "getUpdates", timeout=20)
            j = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
            if not j.get("ok"):
                raise NotifyError("Telegram rejected the bot token: " + str(j.get("description", r.status_code)))
            chats = [(u.get("message") or u.get("my_chat_member") or {}).get("chat", {}) for u in j.get("result", [])]
            chats = [c for c in chats if c.get("type") == "private" and c.get("id")]
            if not chats:
                who = ""
                try:
                    me = requests.get(api + "getMe", timeout=15).json().get("result") or {}
                    if me.get("username"):
                        who = f"@{me['username']}"
                except Exception:  # noqa: BLE001
                    pass
                if who:
                    raise NotifyError(f"This token belongs to the bot {who}, but no message to {who} was found. In "
                                      f"Telegram search for {who}, open it, tap Start (or send 'hi'), then click Send "
                                      "test message again. If you messaged a different bot, use that bot's token.")
                raise NotifyError("Open your bot in Telegram, press Start (or send it 'hi'), then click Send test "
                                  "message again")
            chat = str(chats[-1]["id"])
            self.db.set_setting("notify_telegram_chat_id", chat)
            log.info("Telegram chat linked: %s (%s)", chat, chats[-1].get("first_name", ""))
        r = requests.post(api + "sendMessage", timeout=20,
                          data={"chat_id": chat, "text": text.replace("*", ""), "disable_web_page_preview": "true"})
        j = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
        if not j.get("ok"):
            desc = str(j.get("description", f"HTTP {r.status_code}"))
            if "chat not found" in desc or "blocked" in desc:
                self.db.set_setting("notify_telegram_chat_id", "")
                desc += " - open your bot in Telegram, press Start, then try again"
            raise NotifyError("Telegram refused the message: " + desc)
        return "Sent via Telegram"

    @staticmethod
    def _flat(text: str) -> str:
        """One line, as WhatsApp template variables may not contain new lines."""
        lines = [ln.replace("*", "").strip() for ln in text.splitlines() if ln.strip()]
        return " | ".join(lines)[:1000] or "-"

    def _twilio_post(self, sid, token, sender, phone, text, content_sid):
        import requests
        data = {"From": sender, "To": "whatsapp:" + phone}
        if content_sid:
            data["ContentSid"] = content_sid
            if content_sid == self._s("notify_twilio_own_template"):
                data["ContentVariables"] = json.dumps({"1": self._flat(text)})
            else:
                data["ContentVariables"] = json.dumps(self._template_vars(content_sid, sid, token, text))
        else:
            data["Body"] = text
        return requests.post(TWILIO_URL.format(sid=sid), auth=(sid, token), timeout=20, data=data)

    def _create_template(self, sid: str, token: str) -> str:
        import requests
        r = requests.post("https://content.twilio.com/v1/Content", auth=(sid, token), timeout=20, json={
            "friendly_name": "minisoc_security_alert",
            "language": "en",
            "variables": {"1": "MiniSOC alert details"},
            "types": {"twilio/text": {"body": "MiniSOC security alert: {{1}}"}},
        })
        if r.status_code not in (200, 201):
            raise NotifyError("Twilio would not create a message template for MiniSOC: " + r.text[:200])
        new_sid = r.json().get("sid", "")
        if not new_sid.startswith("HX"):
            raise NotifyError("Twilio returned no template ID")
        self.db.set_setting("notify_twilio_own_template", new_sid)
        return new_sid

    @staticmethod
    def _split(text: str) -> list[str]:
        lines = [ln.replace("*", "").strip() for ln in text.splitlines() if ln.strip()]
        head = lines[0] if lines else text
        rest = "; ".join(lines[1:])
        return [head[:900], (rest or time.strftime("%Y-%m-%d %H:%M:%S"))[:900], time.strftime("%Y-%m-%d %H:%M:%S")]

    def _template_vars(self, content_sid: str, sid: str, token: str, text: str) -> dict:
        """Fill a Twilio Content template's variables {{1}}, {{2}}... with the alert text."""
        import requests
        parts = self._split(text)
        keys = ["1", "2"]
        try:   # read which variables the template has
            r = requests.get(f"https://content.twilio.com/v1/Content/{content_sid}", auth=(sid, token), timeout=15)
            if r.status_code == 200:
                found = sorted((r.json().get("variables") or {}).keys(), key=lambda k: (len(k), k))
                if found:
                    keys = found
        except Exception:  # noqa: BLE001 - fall back to two variables
            pass
        out = {}
        for i, k in enumerate(keys):
            out[k] = parts[i] if i < len(parts) else "-"
        return out

    def send_async(self, text: str, key: str = "") -> bool:
        """Send in the background (never blocks a web request). One message per key per cooldown period."""
        if not self.enabled():
            return False
        now = time.time()
        with self._lock:
            if key and now - self._last.get(key, 0) < self.cooldown:
                return False
            if key:
                self._last[key] = now

        def work():
            try:
                log.info("WhatsApp notification: %s", self.send(text))
            except Exception as exc:  # noqa: BLE001 - a failed notification must never break MiniSOC
                log.warning("WhatsApp notification failed: %s", exc)

        threading.Thread(target=work, name="whatsapp-notify", daemon=True).start()
        return True
