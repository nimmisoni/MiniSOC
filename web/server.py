"""
MiniSOC web interface (Flask) - served on localhost.

    python main.py                  -> http://127.0.0.1:5000
    python main.py --port 8080

Architecture: Browser (SPA in web/static) -> REST/JSON API (this file) ->
AppController (same core/integrations as the desktop GUI) -> SQLite.
Long operations (scans, IOC lookups, reports, PCAP analysis) run as
background jobs; the browser polls /api/jobs/<id> for live console output.

Security: binds to 127.0.0.1 by default, session login (PBKDF2 passwords),
SameSite=Strict cookies + mandatory X-Requested-With header on API calls
(CSRF protection), all tool inputs validated in core/validators.py.
"""
from __future__ import annotations

import os
import secrets
import threading
import time
import uuid
from collections import deque
from functools import wraps
from pathlib import Path

from flask import Flask, abort, jsonify, request, send_file, send_from_directory, session
from werkzeug.utils import secure_filename

from core.config import (APP_FULL_NAME, APP_VERSION, CAPTURES_DIR, DEFAULT_SETTINGS, REPORTS_DIR,
                         SAMPLE_LOGS_DIR, SAMPLE_PCAP_PATH, SEVERITY_RANK)
from core.database import DatabaseError
from core import rbac
from core.logger import get_logger
from core.report_generator import PERIODS, SECTIONS, ReportGenerator
from core.tool_manager import PYTHON_LIBS, TOOLS, ToolNotAvailable, is_admin, python_lib_status
from core.traffic_analyzer import TrafficAnalyzer
from core.validators import (ValidationError, detect_ioc_type, validate_bpf, validate_domain, validate_positive_int,
                             validate_scan_target, validate_url_target)
from integrations.network_capture import NetworkMonitor, active_connections, list_interfaces
from integrations.nmap_integration import PROFILES, TIMINGS, classify_port

log = get_logger("web")
STATIC = Path(__file__).resolve().parent / "static"
UPLOADS = Path(__file__).resolve().parent.parent / "captures" / "uploads"
THRESHOLD_KEYS = ("portscan_threshold", "portscan_window_seconds", "synflood_threshold", "icmpflood_threshold",
                  "dns_query_length_threshold", "exfil_bytes_threshold")
SECRET_KEYS = {"api_virustotal", "api_abuseipdb", "api_otx", "api_abusech", "notify_callmebot_key",
               "notify_twilio_token", "notify_telegram_token"}


# ---------------------------------------------------------------- jobs
class Job:
    def __init__(self, kind: str, target: str):
        self.id = uuid.uuid4().hex[:12]
        self.kind = kind
        self.target = target
        self.status = "running"
        self.lines: list[str] = []
        self.progress = ""
        self.result = None
        self.error = ""
        self.started = time.time()
        self.cancel_fn = None
        self._lock = threading.Lock()

    def write(self, line: str) -> None:
        with self._lock:
            self.lines.append(str(line))
            if len(self.lines) > 20000:
                self.lines = self.lines[-15000:]

    def view(self, since: int) -> dict:
        with self._lock:
            lines = self.lines[since:]
            total = len(self.lines)
        return {"id": self.id, "kind": self.kind, "target": self.target, "status": self.status, "lines": lines,
                "next": total, "progress": self.progress, "error": self.error,
                "result": self.result if self.status != "running" else None,
                "elapsed": round(time.time() - self.started, 1)}


class CaptureSession:
    """Live TShark capture state (one at a time)."""

    def __init__(self):
        self.lock = threading.Lock()
        self.packets: deque = deque(maxlen=5000)
        self.seq = 0
        self.running = False
        self.capture_id = None
        self.file = ""
        self.stderr: list[str] = []
        self.analyzer: TrafficAnalyzer | None = None
        self.detections: list[dict] = []
        self.count = 0
        self.message = ""


def create_app(controller) -> Flask:
    app = Flask(__name__, static_folder=None)
    c = controller
    db = c.db
    key = db.get_setting("web_secret_key", "")
    if not key:
        key = secrets.token_hex(32)
        db.set_setting("web_secret_key", key)
    app.config.update(SECRET_KEY=key, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      MAX_CONTENT_LENGTH=500 * 1024 * 1024, JSON_SORT_KEYS=False)
    jobs: dict[str, Job] = {}
    cap = CaptureSession()
    last_pcap: dict = {}
    reports = ReportGenerator(db)

    # ------------------------------------------------------------ helpers
    def ok(data=None, **kw):
        out = {"ok": True}
        if data is not None:
            out["data"] = data
        out.update(kw)
        return jsonify(out)

    def fail(msg, code=400):
        return jsonify({"ok": False, "error": str(msg)}), code

    def body() -> dict:
        return request.get_json(silent=True) or {}

    def thresholds():
        return {k: db.get_setting(k) for k in THRESHOLD_KEYS}

    def current_user():
        uid = session.get("uid")
        if not uid:
            return None
        user = db.query_one("SELECT id, username, role, last_login, disabled FROM users WHERE id = ?", (uid,))
        if not user or user.get("disabled"):
            return None                      # deleted or disabled accounts lose access immediately
        return user

    def login_required(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            user = current_user()
            if not user:
                return fail("Not signed in", 401)
            c.current_user = user
            need = rbac.required_permission(request.endpoint, request.method)
            if need not in rbac.permissions_for(user.get("role")):
                role = rbac.ROLES[rbac.normalize_role(user.get("role"))]
                audit("MiniSOC Access Denied", "Low", user["username"],
                      f"{role} '{user['username']}' was denied {request.method} {request.path} "
                      f"(needs permission: {need})")
                return fail(f"Access denied: your role ({role}) cannot do this. "
                            f"Required permission: {rbac.PERMISSIONS[need]}.", 403)
            return fn(*a, **kw)
        return wrapper

    def require_auth_confirmation(target: str, tool: str):
        if not body().get("authorized"):
            raise ValidationError("You must confirm that you are authorized to scan this target.")
        allowed, msg = c.check_scope(target)
        if not allowed:
            raise ValidationError(msg)
        c.record_authorization(target, tool)

    def start_job(kind: str, target: str, fn, cancel_fn=None) -> Job:
        job = Job(kind, target)
        job.cancel_fn = cancel_fn
        jobs[job.id] = job
        # forget old finished jobs
        for jid in [j for j, v in jobs.items() if v.status != "running" and time.time() - v.started > 3600]:
            jobs.pop(jid, None)

        def runner():
            try:
                job.result = fn(job)
                job.status = "done"
            except Exception as exc:  # noqa: BLE001
                log.exception("Job %s failed", kind)
                job.error = str(exc)
                job.write(f"[!] {exc}")
                job.status = "error"

        threading.Thread(target=runner, name=f"job-{kind}", daemon=True).start()
        return job

    @app.before_request
    def csrf_guard():
        if request.path.startswith("/api/") and request.method in ("POST", "PUT", "DELETE"):
            if request.headers.get("X-Requested-With") != "MiniSOC":
                abort(403)

    @app.errorhandler(ValidationError)
    def _val(e):
        return fail(e)

    @app.errorhandler(ToolNotAvailable)
    def _tool(e):
        return fail(e)

    @app.errorhandler(DatabaseError)
    def _db(e):
        return fail(e)

    # ------------------------------------------------------------ static
    @app.route("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.route("/static/<path:name>")
    def static_files(name):
        return send_from_directory(STATIC, name)

    # -------------------------------------------------------------- auth
    @app.get("/api/me")
    def me():
        user = current_user()
        if user:
            user = {**user, "role": rbac.normalize_role(user.get("role")),
                    "role_label": rbac.ROLES[rbac.normalize_role(user.get("role"))],
                    "permissions": sorted(rbac.permissions_for(user.get("role")))}
        return ok({"user": user, "first_run": db.user_count() == 0, "app": APP_FULL_NAME, "version": APP_VERSION,
                   "admin": is_admin()})

    @app.post("/api/setup")
    def setup():
        if db.user_count() > 0:
            return fail("Setup already completed", 403)
        b = body()
        if b.get("password") != b.get("password2"):
            return fail("Passwords do not match")
        db.create_user(b.get("username", ""), b.get("password", ""), "admin")
        db.set_setting("analyst_name", b.get("username", ""))
        user = db.verify_user(b["username"], b["password"])
        session["uid"] = user["id"]
        audit("MiniSOC Account Created", "Low", user["username"],
              f"First admin account '{user['username']}' created and signed in")
        return ok(user)

    auth_fail_times: dict[str, deque] = {}
    from core.notifier import WhatsAppNotifier, NotifyError
    notifier = WhatsAppNotifier(db)

    def audit(rule: str, severity: str, username: str, message: str) -> None:
        """Record a MiniSOC sign-in event: Log Monitoring page (database) + logs/minisoc.log."""
        ip = request.remote_addr or ""
        agent = (request.headers.get("User-Agent") or "")[:120]
        log.info("AUTH %s user=%s ip=%s agent=%s", rule, username, ip, agent)
        try:
            db.add_log_event(rule, severity, f"{message} (browser: {agent})" if agent else message,
                             file_path="MiniSOC web sign-in", src_ip=ip, username=username[:64])
            c.events.publish("logs.updated", None)
        except Exception:  # noqa: BLE001 - auditing must never block sign-in
            log.exception("Could not record sign-in event")

    @app.post("/api/login")
    def login():
        b = body()
        username = str(b.get("username", ""))[:64]
        user = db.verify_user(username, b.get("password", ""))
        if not user and db.is_user_disabled(username):
            audit("MiniSOC Login Blocked", "Medium", username,
                  f"Sign-in attempt for disabled account '{username}'")
        if not user:
            audit("MiniSOC Login Failed", "Medium", username, f"Failed MiniSOC sign-in for user '{username}'")
            ip = request.remote_addr or "?"
            now = time.time()
            times = auth_fail_times.setdefault(ip, deque(maxlen=50))
            times.append(now)
            recent = [t for t in times if now - t <= 300]
            c.alerts.raise_alert("Low", "Failed Login", f"Failed MiniSOC sign-in for user '{username}' from {ip}",
                                 "MiniSOC Authentication", src_ip=ip if ip != "?" else "")
            if len(recent) >= 3:
                notifier.send_async(
                    "\U0001F6A8 *MiniSOC alert: possible brute-force attack*\n"
                    f"{len(recent)} failed MiniSOC sign-ins in 5 minutes\n"
                    f"Username tried: {username or '(empty)'}\nFrom IP: {ip}\n"
                    f"Time: {time.strftime('%Y-%m-%d %H:%M:%S')}\n"
                    f"Open MiniSOC: http://127.0.0.1:{request.host.split(':')[-1] if ':' in request.host else '5000'}",
                    key=f"bruteforce:{ip}")
                c.alerts.raise_alert("High", "Brute Force Attack",
                                     f"{len(recent)} failed MiniSOC sign-ins from {ip} in 5 minutes "
                                     f"(last username tried: '{username}')", "MiniSOC Authentication",
                                     src_ip=ip if ip != "?" else "")
            time.sleep(0.5)
            return fail("Invalid username or password", 401)
        session.clear()
        session["uid"] = user["id"]
        audit("MiniSOC Login Success", "Info", user["username"], f"User '{user['username']}' signed in to MiniSOC")
        return ok(user)

    @app.post("/api/logout")
    def logout():
        user = current_user()
        if user:
            audit("MiniSOC Logout", "Info", user["username"], f"User '{user['username']}' signed out of MiniSOC")
        session.clear()
        return ok()

    # ---------------------------------------------------------- dashboard
    @app.get("/api/dashboard")
    @login_required
    def dashboard():
        import psutil
        from datetime import datetime, timedelta
        s = db.dashboard_stats()
        try:
            conns = sum(1 for x in psutil.net_connections(kind="inet") if x.status == "ESTABLISHED")
        except (psutil.AccessDenied, PermissionError):
            conns = None
        disk_path = os.path.abspath(os.sep)
        disk = psutil.disk_usage(disk_path)
        io = psutil.net_io_counters()
        tl = {r["hour"]: r["c"] for r in db.alerts_timeline(24)}
        now = datetime.now()
        hours = [(now - timedelta(hours=h)).strftime("%Y-%m-%d %H") for h in range(23, -1, -1)]
        since = (now - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
        proto = {r["protocol"]: int(r["n"] or 0) for r in db.query(
            "SELECT protocol, SUM(length) n FROM network_events WHERE event_type='protocol_stats' AND timestamp >= ?"
            " GROUP BY protocol ORDER BY n DESC LIMIT 8", (since,))}
        snap = c.network.snapshot()
        for k, v in snap.get("unsaved", {}).items():
            if k != "TOTAL":
                proto[k] = proto.get(k, 0) + v
        return ok({
            "stats": {**s, "suspicious_ips": s["suspicious_ips"][:15]},
            "connections": conns,
            "system": {"cpu": psutil.cpu_percent(interval=None), "cores": psutil.cpu_count(),
                       "mem": psutil.virtual_memory().percent, "mem_total": psutil.virtual_memory().total,
                       "disk": disk.percent, "disk_total": disk.total, "sent": io.bytes_sent, "recv": io.bytes_recv},
            "timeline": {"labels": [h[-2:] + "h" for h in hours], "values": [tl.get(h, 0) for h in hours]},
            "protocols": dict(sorted(proto.items(), key=lambda kv: -kv[1])[:8]),
            "monitor": {"engine": snap["engine"], "packets": snap["counters"].get("TOTAL", 0),
                        "logs": c.log_monitor.mode},
            "recent_alerts": db.list_alerts(limit=12),
            "recent_events": db.list_log_events(limit=15),
            "log_counts": log_counts(),
            "recent_incidents": db.list_incidents(limit=10),
            "recent_scans": db.list_scans(limit=10),
            "tools": {n: i.usable for n, i in c.tools.status().items()},
        })

    # ------------------------------------------------------------- jobs
    @app.get("/api/jobs/<jid>")
    @login_required
    def job_status(jid):
        job = jobs.get(jid)
        if not job:
            return fail("Unknown job", 404)
        return ok(job.view(int(request.args.get("since", 0))))

    @app.post("/api/jobs/<jid>/cancel")
    @login_required
    def job_cancel(jid):
        job = jobs.get(jid)
        if job and job.cancel_fn:
            job.cancel_fn()
            job.write("[!] Cancellation requested ...")
        return ok()

    # ---------------------------------------------------------- network
    @app.get("/api/network/info")
    @login_required
    def net_info():
        can, why = NetworkMonitor.can_sniff()
        return ok({"interfaces": list_interfaces(), "can_sniff": can, "reason": why,
                   "default_interface": db.get_setting("default_interface", "")})

    @app.post("/api/network/start")
    @login_required
    def net_start():
        b = body()
        bpf = validate_bpf(b.get("bpf", ""))
        engine = c.network.start(b.get("interface", ""), bpf, prefer_scapy=b.get("engine") == "scapy")
        return ok({"engine": engine})

    @app.post("/api/network/stop")
    @login_required
    def net_stop():
        c.network.stop()
        return ok()

    @app.get("/api/network/status")
    @login_required
    def net_status():
        since = int(request.args.get("since", 0))
        snap = c.network.snapshot()
        pk = c.network.packets_since(since)[-400:]
        return ok({**snap, "packets": pk, "next": pk[-1]["seq"] if pk else since})

    @app.get("/api/network/connections")
    @login_required
    def net_conns():
        rows = active_connections(c.watchlist())
        if request.args.get("external") == "1":
            rows = [r for r in rows if r["external"]]
        rows.sort(key=lambda r: (not r["suspicious"], r["status"] != "ESTABLISHED"))
        return ok(rows)

    # ------------------------------------------------------------- nmap
    @app.get("/api/nmap/options")
    @login_required
    def nmap_opts():
        info = c.tools.info("nmap")
        return ok({"profiles": {k: {"ports": v["ports"], "root": v["root"]} for k, v in PROFILES.items()},
                   "timings": TIMINGS, "available": info.available, "version": info.version, "path": info.path,
                   "hint": c.tools.install_hint("nmap"), "admin": is_admin()})

    @app.post("/api/nmap/scan")
    @login_required
    def nmap_scan():
        b = body()
        target = validate_scan_target(b.get("target", ""))
        if not c.tools.is_available("nmap"):
            raise ToolNotAvailable(c.tools.install_hint("nmap"))
        require_auth_confirmation(target, "Nmap")

        def run(job):
            res = c.scans.run_nmap(target, b.get("profile", "Service & Version Detection"), b.get("ports", ""),
                                   b.get("timing", "T3 (normal)"), bool(b.get("skip_ping")), bool(b.get("scripts")),
                                   job.write)
            return {"scan_id": res["scan_id"], "status": res["status"], "summary": res["summary"],
                    "hosts": res["hosts"]}
        return ok(start_job("nmap", target, run, c.scans.nmap.cancel).view(0))

    @app.get("/api/scans")
    @login_required
    def scans():
        tools = [t for t in request.args.get("tools", "").split(",") if t]
        return ok(db.list_scans(tools=tools or None))

    @app.get("/api/scans/<int:sid>")
    @login_required
    def scan_detail(sid):
        import json
        s = db.get_scan(sid)
        if not s:
            return fail("Not found", 404)
        try:
            s["result"] = json.loads(s.pop("result_json") or "null")
        except ValueError:
            s["result"] = None
        return ok(s)

    @app.delete("/api/scans/<int:sid>")
    @login_required
    def scan_delete(sid):
        db.delete_scan(sid)
        return ok()

    @app.post("/api/nmap/classify")
    @login_required
    def nmap_classify():
        out = []
        for h in body().get("hosts", []):
            for p in h.get("ports", []):
                sev, why = classify_port(p) if p.get("state") == "open" else ("Info", p.get("reason", ""))
                out.append({**p, "host": h.get("address"), "severity": sev, "why": why})
        return ok(out)

    def log_counts() -> dict:
        q = db.scalar
        return {"total": q("SELECT COUNT(*) FROM log_events"),
                "failed": q("SELECT COUNT(*) FROM log_events WHERE rule LIKE '%Fail%' OR rule LIKE "
                            "'%Invalid User%' OR rule LIKE '%Authentication Failure%'"),
                "bruteforce": (q("SELECT COUNT(*) FROM log_events WHERE rule = 'Brute Force Attack'") or 0)
                + (q("SELECT COUNT(*) FROM alerts WHERE category = 'Brute Force Attack' "
                     "AND source_module = 'MiniSOC Authentication'") or 0),
                "web": q("SELECT COUNT(*) FROM log_events WHERE rule LIKE '%Attempt' OR rule LIKE "
                         "'Web %' OR rule = 'Security Scanner Detected'")}

    # ---------------------------------------------------------- tshark
    @app.get("/api/tshark/info")
    @login_required
    def tshark_info():
        info = c.tools.info("tshark")
        data = {"available": info.available, "version": info.version, "path": info.path,
                "hint": c.tools.install_hint("tshark"), "interfaces": [], "error": ""}
        if info.available:
            try:
                data["interfaces"] = [{"name": n, "label": lbl} for n, lbl in c.tshark.list_interfaces()]
            except Exception as exc:  # noqa: BLE001
                data["error"] = str(exc)
        return ok(data)

    @app.post("/api/tshark/start")
    @login_required
    def tshark_start():
        if cap.running:
            return fail("A capture is already running")
        if not c.tools.is_available("tshark"):
            raise ToolNotAvailable(c.tools.install_hint("tshark"))
        b = body()
        iface = str(b.get("interface", ""))
        if not iface or iface.startswith("-"):
            raise ValidationError("Select a capture interface")
        bpf = validate_bpf(b.get("filter", ""))
        maxdur = db.get_int_setting("tshark_max_duration", 3600)
        duration = validate_positive_int(b.get("duration", 60), "Duration", 0, maxdur)
        maxpk = validate_positive_int(b.get("max_packets", 5000), "Max packets", 0, 10_000_000)
        CAPTURES_DIR.mkdir(parents=True, exist_ok=True)
        iface_label = c.tshark.display_name(iface)
        safe_iface = secure_filename(iface_label)[:20] or "iface"
        fname = CAPTURES_DIR / f"capture_{time.strftime('%Y%m%d_%H%M%S')}_{safe_iface}.pcap"
        with cap.lock:
            cap.packets.clear()
            cap.seq = 0
            cap.count = 0
            cap.detections = []
            cap.stderr = []
            cap.file = str(fname)
            cap.running = True
            cap.message = f"Capturing on {iface_label}" + (f" (filter: {bpf})" if bpf else "")
            cap.analyzer = TrafficAnalyzer(thresholds(), c.watchlist())
            cap.capture_id = db.add_capture(iface_label, bpf, str(fname), c.user_id)

        def on_packet(p):
            p["proto_disp"] = (p.get("app") or p.get("proto") or "").upper()
            with cap.lock:
                cap.seq += 1
                cap.count += 1
                p["seq"] = cap.seq
                cap.packets.append(p)
                dets = cap.analyzer.process(p) if cap.analyzer else []
            for d in dets:
                cap.detections.insert(0, d.as_dict())
                db.add_network_event("detection", "", d.src, None, d.dst.split(",")[0], None, None, d.severity,
                                     f"{d.rule}: {d.description}", "tshark")
                c.alerts.raise_alert(d.severity, d.rule, d.description, "Wireshark Analyzer (live)", src_ip=d.src,
                                     dst_ip=d.dst.split(",")[0])

        def worker():
            import json
            try:
                res = c.tshark.capture(iface, str(fname), bpf, duration, maxpk, on_packet, cap.stderr.append, maxdur)
                okf = fname.exists()
                cap.message = (f"Capture saved: {fname.name} ({cap.count} packets)" if okf else
                               "Capture failed: " + ("\n".join(cap.stderr[-5:]) or res.stderr)[:600])
                if okf and cap.count == 0:
                    cap.message = ("Capture failed: 0 packets. " + (
                        f"The capture filter '{bpf}' matched nothing - clear the filter and try again."
                        if bpf else f"No traffic seen on {iface_label} - choose Wi-Fi or Ethernet (the adapter you "
                                    "use for internet) and browse a website while capturing."))
                db.update_capture(cap.capture_id, ended_at=time.strftime("%Y-%m-%d %H:%M:%S"),
                                  packet_count=cap.count, status="Completed" if okf else "Error",
                                  summary_json=json.dumps(cap.analyzer.summary() if cap.analyzer else {},
                                                          default=str))
            except Exception as exc:  # noqa: BLE001
                cap.message = f"Capture failed: {exc}"
                db.update_capture(cap.capture_id, status="Error", ended_at=time.strftime("%Y-%m-%d %H:%M:%S"))
            finally:
                cap.running = False

        threading.Thread(target=worker, daemon=True).start()
        return ok({"file": str(fname)})

    @app.post("/api/tshark/stop")
    @login_required
    def tshark_stop():
        c.tshark.stop()
        return ok()

    @app.get("/api/tshark/status")
    @login_required
    def tshark_status():
        since = int(request.args.get("since", 0))
        with cap.lock:
            pk = [p for p in cap.packets if p["seq"] > since][-500:]
            stats = cap.analyzer.summary() if cap.analyzer else None
        return ok({"running": cap.running, "count": cap.count, "message": cap.message, "packets": pk,
                   "next": pk[-1]["seq"] if pk else since, "detections": cap.detections[:200], "stats": stats,
                   "file": cap.file})

    def _analyze_pcap(path: str, dfilter: str):
        def run(job):
            job.write(f"[*] Reading {Path(path).name} ...")
            pkts, engine = c.tshark.read_pcap(path, dfilter if c.tshark.available else "", on_status=job.write)
            job.write(f"[*] {len(pkts)} packets decoded with {engine}; running detection rules ...")
            an = TrafficAnalyzer(thresholds(), c.watchlist())
            summary, dets = an.analyze_packets(pkts)
            for d in dets:
                db.add_network_event("detection", "", d.src, None, d.dst.split(",")[0], None, None, d.severity,
                                     f"{d.rule}: {d.description}", "pcap")
                c.alerts.raise_alert(d.severity, d.rule, d.description, f"Wireshark Analyzer ({Path(path).name})",
                                     src_ip=d.src, dst_ip=d.dst.split(",")[0])
            for p in pkts:
                p["proto_disp"] = (p.get("app") or p.get("proto") or "").upper()
            last_pcap.update(path=path)
            job.write(f"[+] {len(dets)} suspicious pattern(s) detected")
            return {"file": path, "name": Path(path).name, "engine": engine, "total": len(pkts),
                    "packets": pkts[:10000], "summary": summary, "detections": [d.as_dict() for d in dets],
                    "filter_note": "Display filters need TShark" if dfilter and engine != "TShark" else ""}
        return start_job("pcap", Path(path).name, run)

    @app.post("/api/pcap/analyze")
    @login_required
    def pcap_analyze():
        b = body()
        src = b.get("source", "")
        dfilter = str(b.get("filter", "")).strip()
        if any(ch in dfilter for ch in (";", "`", "$", "\n")) or dfilter.startswith("-"):
            raise ValidationError("Display filter contains forbidden characters.")
        if src == "sample":
            path = str(SAMPLE_PCAP_PATH)
        elif src == "capture":
            row = db.query_one("SELECT file_path FROM packet_captures WHERE id = ?", (int(b.get("id", 0)),))
            path = row["file_path"] if row else ""
        elif src == "last":
            path = last_pcap.get("path", "")
        else:
            path = str(b.get("path", "")).strip()
        if not path or not Path(path).is_file():
            raise ValidationError(f"Capture file not found: {path}")
        return ok(_analyze_pcap(path, dfilter).view(0))

    @app.post("/api/pcap/upload")
    @login_required
    def pcap_upload():
        f = request.files.get("file")
        if not f or not f.filename:
            return fail("No file uploaded")
        name = secure_filename(f.filename)
        if not name.lower().endswith((".pcap", ".pcapng", ".cap")):
            return fail("Only .pcap, .pcapng or .cap files are accepted")
        UPLOADS.mkdir(parents=True, exist_ok=True)
        dest = UPLOADS / f"{time.strftime('%Y%m%d_%H%M%S')}_{name}"
        f.save(dest)
        return ok(_analyze_pcap(str(dest), request.form.get("filter", "")).view(0))

    @app.get("/api/captures")
    @login_required
    def captures():
        return ok(db.list_captures())

    @app.get("/api/captures/<int:cid>/download")
    @login_required
    def capture_download(cid):
        row = db.query_one("SELECT file_path FROM packet_captures WHERE id = ?", (cid,))
        if not row or not Path(row["file_path"]).is_file():
            abort(404)
        return send_file(row["file_path"], as_attachment=True)

    # --------------------------------------------------------------- IOC
    @app.post("/api/ioc/analyze")
    @login_required
    def ioc_analyze():
        b = body()
        values = [v.strip() for v in (b.get("values") or [b.get("value", "")]) if v and v.strip()][:50]
        valid = [v for v in values if detect_ioc_type(v)]
        if not valid:
            raise ValidationError("Enter a valid IP address, domain, URL or MD5/SHA1/SHA256 hash.")
        whois = bool(b.get("whois", True))
        uid = c.user_id

        def run(job):
            out = []
            for v in valid:
                job.write(f"[*] Investigating {v} ...")
                c.current_user = {"id": uid}
                r = c.ioc.analyze(v, True, whois)
                job.write(f"    -> {r['risk_level']}: {r['verdict']}")
                out.append(r)
            return out
        return ok(start_job("ioc", valid[0], run).view(0))

    @app.get("/api/ioc/history")
    @login_required
    def ioc_history():
        return ok(db.list_iocs(search=request.args.get("q", "")))

    @app.get("/api/ioc/<int:iid>")
    @login_required
    def ioc_detail(iid):
        import json
        rec = db.get_ioc(iid)
        if not rec:
            return fail("Not found", 404)
        d = json.loads(rec["details_json"] or "{}")
        return ok({"id": rec["id"], "value": rec["ioc_value"], "type": rec["ioc_type"], "valid": True,
                   "risk_level": rec["risk_level"], "risk_score": rec["risk_score"], "verdict": rec["verdict"],
                   "confirmed_malicious": bool(rec["confirmed_malicious"]), "enrichment": d.get("enrichment", {}),
                   "heuristics": d.get("heuristics", []), "sources": d.get("sources", [])})

    @app.get("/api/ioc/sources")
    @login_required
    def ioc_sources():
        feeds = c.feeds.status()
        return ok({**c.ioc.intel.configured_sources(),
                   "_feeds": [f["name"] for f in feeds if f["entries"]],
                   "_feeds_missing": [f["name"] for f in feeds if not f["entries"]]})

    # ---------------------------------------------------------- web scan
    @app.post("/api/webscan")
    @login_required
    def webscan():
        b = body()
        url = validate_url_target(b.get("url", ""))
        tools = [t for t in b.get("tools", []) if t in ("whatweb", "nikto", "gobuster", "nuclei")]
        if not tools:
            raise ValidationError("Select at least one scanner.")
        installed = [t for t in tools if c.tools.is_available(t)]
        if not installed:
            raise ToolNotAvailable("\n\n".join(c.tools.install_hint(t) for t in tools))
        require_auth_confirmation(url, ", ".join(installed))
        opts = {k: b.get(k) for k in ("wordlist", "threads", "extensions", "nuclei_severity", "nuclei_tags",
                                      "aggression") if b.get(k) not in (None, "")}

        def run(job):
            skipped = [t for t in tools if t not in installed]
            if skipped:
                job.write(f"[!] Skipping tools that are not installed: {', '.join(skipped)}")

            def prog(tool, i, n):
                job.progress = f"{tool} ({i}/{n})"
            res = c.scans.run_web_scan(url, installed, opts, job.write, prog)
            return [{"tool": r.get("tool"), "status": r.get("status"), "summary": r.get("summary"),
                     "scan_id": r.get("scan_id"), "findings": len(r.get("findings", []))} for r in res]
        return ok(start_job("webscan", url, run, c.scans.cancel_web).view(0))

    @app.get("/api/findings")
    @login_required
    def findings():
        a = request.args
        tools = [t for t in a.get("tools", "").split(",") if t] or None
        scan_ids = [int(x) for x in a.get("scans", "").split(",") if x.isdigit()]
        if scan_ids:
            rows = []
            for sid in scan_ids:
                rows += db.list_findings(scan_id=sid, severity=a.get("severity"), search=a.get("q", ""), tools=tools)
        else:
            rows = db.list_findings(severity=a.get("severity"), search=a.get("q", ""), tools=tools, limit=3000)
        rows.sort(key=lambda r: (-SEVERITY_RANK.get(r["severity"], 0), -r["id"]))
        return ok(rows)

    @app.get("/api/webscan/options")
    @login_required
    def webscan_opts():
        st = c.tools.status() or c.tools.detect_all()
        from core.tool_manager import IS_WINDOWS
        return ok({"tools": {t: {"available": st[t].available, "version": st[t].version,
                                 "hint": "Settings \u2192 Tools \u2192 Install missing tools" if IS_WINDOWS else
                                 (st[t].install.get("kali/debian") or next(iter(st[t].install.values()), ""))}
                             for t in ("whatweb", "nikto", "gobuster", "nuclei") if t in st},
                   "wordlist": db.get_setting("gobuster_wordlist"), "threads": db.get_setting("gobuster_threads")})

    # ------------------------------------------------------------- OSINT
    @app.post("/api/osint")
    @login_required
    def osint():
        b = body()
        domain = validate_domain(b.get("domain", ""))
        if b.get("whatweb"):
            require_auth_confirmation(domain, "WhatWeb (active fingerprinting)")

        def run(job):
            return c.scans.run_osint(domain, bool(b.get("whois")), bool(b.get("dns")), bool(b.get("harvester")),
                                     bool(b.get("crtsh")), bool(b.get("whatweb")),
                                     str(b.get("sources") or db.get_setting("harvester_sources")), job.write)

        def cancel():
            c.scans.harvester.cancel()
            c.scans.whatweb.cancel()
        return ok(start_job("osint", domain, run, cancel).view(0))

    @app.get("/api/osint/status")
    @login_required
    def osint_status():
        from integrations.whois_dns import HAVE_DNSPYTHON, HAVE_PYWHOIS
        st = c.tools.status()
        return ok({**{n: (st[n].available if n in st else None) for n in ("theHarvester", "whatweb", "whois", "dig")},
                   "dnspython": HAVE_DNSPYTHON, "python-whois": HAVE_PYWHOIS,
                   "sources": db.get_setting("harvester_sources")})

    # -------------------------------------------------------------- logs
    @app.get("/api/logs/state")
    @login_required
    def logs_state():
        lm = c.log_monitor
        paths = []
        for r in db.list_monitored_logs():
            paths.append({**r, "status": lm.errors.get(r["path"], "") or ("watching" if lm.running and r["enabled"]
                                                                          else "idle")})
        q = db.scalar
        return ok({"running": lm.running, "mode": lm.mode, "lines": lm.lines_processed, "paths": paths,
                   "counts": log_counts(),
                   "top_ips": db.query("SELECT src_ip, COUNT(*) c FROM log_events WHERE IFNULL(src_ip,'') != '' "
                                       "GROUP BY src_ip ORDER BY c DESC LIMIT 8")})

    @app.get("/api/logs/events")
    @login_required
    def logs_events():
        rows = db.list_log_events(limit=2000, severity=request.args.get("severity"), search=request.args.get("q", ""))
        for r in rows:
            r["file"] = os.path.basename(r.get("file_path") or "")
        return ok(rows)

    def _restart_logs():
        """Log monitoring is always on: reload the watched paths."""
        if c.log_monitor.running:
            c.log_monitor.stop()
        c.log_monitor.start()

    @app.post("/api/logs/paths")
    @login_required
    def logs_add():
        p = str(body().get("path", "")).strip().strip('"')
        if not p or not os.path.exists(p):
            raise ValidationError(f"Path does not exist on this computer: {p}")
        db.add_monitored_log(os.path.abspath(p))
        _restart_logs()
        return ok()

    @app.post("/api/logs/paths/<int:pid>/<action>")
    @login_required
    def logs_path_action(pid, action):
        row = db.query_one("SELECT * FROM monitored_logs WHERE id = ?", (pid,))
        if not row:
            return fail("Not found", 404)
        if action == "remove":
            db.remove_monitored_log(pid)
            purged = db.purge_log_file_data(row["path"])
            _restart_logs()
            return ok(purged)
        elif action == "toggle":
            db.update_monitored_log(pid, enabled=0 if row["enabled"] else 1)
        elif action == "reset":
            db.update_monitored_log(pid, last_position=0, last_inode=None)
        else:
            return fail("Unknown action")
        _restart_logs()
        return ok()

    @app.post("/api/logs/system")
    @login_required
    def logs_system():
        cands = ["/var/log/auth.log", "/var/log/secure", "/var/log/syslog", "/var/log/apache2/access.log",
                 "/var/log/nginx/access.log", "/var/log/ufw.log", "/var/log/fail2ban.log"]
        added = [p for p in cands if os.path.exists(p)]
        for p in added:
            db.add_monitored_log(p)
        _restart_logs()
        return ok(added)

    @app.post("/api/logs/analyze")
    @login_required
    def logs_analyze():
        f = request.files.get("file")
        if f and f.filename:
            UPLOADS.mkdir(parents=True, exist_ok=True)
            dest = UPLOADS / f"{time.strftime('%Y%m%d_%H%M%S')}_{secure_filename(f.filename) or 'upload.log'}"
            f.save(dest)
            path = str(dest)
        else:
            path = str(body().get("path", "")).strip().strip('"')
        if not path or not os.path.isfile(path):
            raise ValidationError(f"File not found: {path}")
        return ok(c.log_monitor.analyze_file_once(path))

    @app.post("/api/logs/clear")
    @login_required
    def logs_clear():
        db.clear_table("log_events")
        return ok()

    # ------------------------------------------------------------ alerts
    @app.get("/api/alerts")
    @login_required
    def alerts():
        a = request.args
        rows = db.list_alerts(a.get("severity"), a.get("status"), a.get("q", ""), limit=3000)
        counts = {r["severity"]: r["c"] for r in db.query("SELECT severity, COUNT(*) c FROM alerts GROUP BY severity")}
        return ok(rows, counts=counts, new=db.count_new_alerts())

    @app.post("/api/alerts/status")
    @login_required
    def alerts_status():
        b = body()
        if b.get("status") not in ("New", "Acknowledged", "Closed"):
            raise ValidationError("Invalid status")
        db.set_alert_status([int(i) for i in b.get("ids", [])], b["status"])
        return ok()

    @app.post("/api/alerts/delete")
    @login_required
    def alerts_delete():
        db.delete_alerts([int(i) for i in body().get("ids", [])])
        return ok()

    @app.post("/api/alerts/escalate")
    @login_required
    def alerts_escalate():
        b = body()
        ids = [int(i) for i in b.get("ids", [])]
        if not ids or not b.get("title"):
            raise ValidationError("Select alerts and enter a title")
        inc = c.alerts.escalate_alerts(ids, b["title"], b.get("severity", "Medium"), b.get("description", ""),
                                       c.analyst)
        return ok({"incident_id": inc})

    # --------------------------------------------------------- incidents
    @app.get("/api/incidents")
    @login_required
    def incidents():
        a = request.args
        return ok(db.list_incidents(a.get("status"), a.get("severity"), a.get("q", "")))

    @app.get("/api/incidents/<int:iid>")
    @login_required
    def incident(iid):
        inc = db.get_incident(iid)
        if not inc:
            return fail("Not found", 404)
        return ok({**inc, "notes": db.list_incident_notes(iid), "alerts": db.alerts_for_incident(iid)})

    @app.post("/api/incidents")
    @login_required
    def incident_create():
        b = body()
        if not b.get("title"):
            raise ValidationError("Title is required")
        iid = db.create_incident(b["title"], b.get("severity", "Medium"), b.get("description", ""),
                                 b.get("assigned_to", c.analyst), "Manual", b.get("src_ip", ""))
        db.add_incident_note(iid, c.analyst, "Incident created manually.")
        return ok({"id": iid})

    @app.put("/api/incidents/<int:iid>")
    @login_required
    def incident_update(iid):
        inc = db.get_incident(iid)
        if not inc:
            return fail("Not found", 404)
        b = body()
        fields = {k: b[k] for k in ("status", "severity", "assigned_to") if k in b}
        if fields.get("status") and fields["status"] not in ("Open", "Investigating", "Resolved"):
            raise ValidationError("Invalid status")
        db.update_incident(iid, **fields)
        if fields.get("status") and fields["status"] != inc["status"]:
            db.add_incident_note(iid, c.analyst, f"Status changed {inc['status']} -> {fields['status']}")
            if fields["status"] == "Resolved":
                db.set_alert_status([a["id"] for a in db.alerts_for_incident(iid)], "Closed")
        return ok()

    @app.post("/api/incidents/<int:iid>/notes")
    @login_required
    def incident_note(iid):
        note = str(body().get("note", "")).strip()
        if not note:
            raise ValidationError("Note is empty")
        db.add_incident_note(iid, c.analyst, note)
        return ok()

    @app.delete("/api/incidents/<int:iid>")
    @login_required
    def incident_delete(iid):
        db.delete_incident(iid)
        return ok()

    # ----------------------------------------------------------- reports
    @app.get("/api/reports")
    @login_required
    def report_list():
        rows = db.list_reports()
        for r in rows:
            r["exists"] = os.path.exists(r["file_path"])
            r["file"] = os.path.basename(r["file_path"])
        return ok(rows, periods=list(PERIODS), sections=SECTIONS, exports=list(ReportGenerator.EXPORTS))

    @app.post("/api/reports")
    @login_required
    def report_create():
        b = body()
        title = str(b.get("title") or "MiniSOC Security Report")[:120]
        period = b.get("period") if b.get("period") in PERIODS else "Last 7 days"
        sections = [s for s in b.get("sections", SECTIONS) if s in SECTIONS] or SECTIONS
        analyst, uid = c.analyst, c.user_id

        def run(job):
            job.write("[*] Collecting data and rendering charts ...")
            path, summary = reports.generate(title, period, sections, analyst, uid)
            job.write(f"[+] Report saved: {path}")
            return {"path": path, "summary": summary}
        return ok(start_job("report", title, run).view(0))

    @app.get("/api/reports/<int:rid>/file")
    @login_required
    def report_file(rid):
        row = db.query_one("SELECT file_path FROM reports WHERE id = ?", (rid,))
        if not row or not os.path.isfile(row["file_path"]):
            abort(404)
        return send_file(row["file_path"], mimetype="application/pdf",
                         as_attachment=request.args.get("download") == "1")

    @app.delete("/api/reports/<int:rid>")
    @login_required
    def report_delete(rid):
        db.delete_report(rid)
        return ok()

    @app.get("/api/export/<dataset>")
    @login_required
    def export(dataset):
        import tempfile
        if dataset not in ReportGenerator.EXPORTS:
            abort(404)
        fd, tmp = tempfile.mkstemp(suffix=".csv")
        os.close(fd)
        reports.export_csv(dataset, tmp)
        return send_file(tmp, as_attachment=True, mimetype="text/csv",
                         download_name=dataset.lower().replace(" ", "_") + ".csv")

    # ---------------------------------------------------------- settings
    @app.get("/api/settings")
    @login_required
    def settings_get():
        me_user = {**c.current_user, "role_label": rbac.ROLES[rbac.normalize_role(c.current_user.get("role"))]}
        if "admin" not in rbac.permissions_for(c.current_user.get("role")):
            return ok({"settings": {}, "defaults": {}, "db_path": "", "db_size": 0, "counts": {}, "users": [],
                       "me": me_user, "limited": True})
        s = db.all_settings()
        s.pop("web_secret_key", None)
        for k in SECRET_KEYS:
            if s.get(k):
                s[k] = "•" * 8 + s[k][-4:]
        counts = {t: db.scalar(f"SELECT COUNT(*) FROM {t}") for t in (
            "alerts", "incidents", "scan_results", "vulnerability_findings", "ioc_analysis", "network_events",
            "log_events", "packet_captures", "reports", "users")}
        return ok({"settings": s, "defaults": DEFAULT_SETTINGS, "db_path": str(db.path), "db_size": db.size_bytes(),
                   "counts": counts, "users": db.list_users(), "me": me_user, "limited": False})

    @app.post("/api/settings")
    @login_required
    def settings_save():
        b = body()
        for k, v in b.items():
            if k == "web_secret_key" or (k not in DEFAULT_SETTINGS and not k.startswith("tool_path_")):
                continue
            v = "" if v is None else str(v)
            if k in SECRET_KEYS and v.startswith("•"):
                continue  # masked value unchanged
            if k.endswith(("_threshold", "_seconds", "_timeout", "_days", "_duration", "_threads")) and v:
                validate_positive_int(v, k, 0, 10**12)
            db.set_setting(k, v.strip())
        return ok()

    @app.post("/api/notify/test")
    @login_required
    def notify_test():
        try:
            res = notifier.send("\u2705 MiniSOC test message - alerts are working.\n"
                                f"Sent {time.strftime('%Y-%m-%d %H:%M:%S')}")
        except NotifyError as exc:
            return fail(str(exc))
        except Exception as exc:  # noqa: BLE001 - network problems
            return fail(f"Could not reach the WhatsApp service: {exc}")
        return ok({"result": res})

    @app.get("/api/tools")
    @login_required
    def tools_get():
        st = c.tools.status() or c.tools.detect_all()
        rows = []
        for name, spec in TOOLS.items():
            i = st.get(name)
            rows.append({"name": name, "available": bool(i and i.available), "builtin": i.builtin if i else "",
                         "version": i.version if i else "",
                         "path": i.path if i else "", "module": spec["module"], "description": spec["description"],
                         "install": spec["install"], "custom_path": db.get_setting(f"tool_path_{name}", "")})
        libs = [{"name": k, "available": v, "purpose": PYTHON_LIBS[k]} for k, v in python_lib_status().items()]
        return ok({"tools": rows, "libs": libs, "admin": is_admin()})

    @app.post("/api/tools/install")
    @login_required
    def tools_install():
        from core.tool_installer import ToolInstaller
        running = [j for j in jobs.values() if j.kind == "install" and j.status == "running"]
        if running:
            return ok(running[0].view(0))
        names = [n for n in body().get("names", []) if n in ToolInstaller.STEPS] or None

        def run(job):
            res = ToolInstaller(c.tools, job.write).install(names, force=bool(body_force))
            c.events.publish("tools.updated", None)
            return res
        body_force = body().get("force", False)
        return ok(start_job("install", "security tools", run).view(0))

    @app.get("/api/feeds")
    @login_required
    def feeds_status():
        return ok(c.feeds.status())

    @app.post("/api/feeds/update")
    @login_required
    def feeds_update():
        def run(job):
            job.write("[*] Downloading free threat-intelligence feeds ...")
            res = c.update_feeds(force=True, log_fn=job.write)
            job.write("[+] Feed update finished")
            return res
        return ok(start_job("feeds", "threat feeds", run).view(0))

    @app.post("/api/tools/recheck")
    @login_required
    def tools_recheck():
        c.detect_tools()
        return ok()

    @app.post("/api/account/password")
    @login_required
    def change_pw():
        b = body()
        if b.get("new") != b.get("new2"):
            raise ValidationError("New passwords do not match")
        if not db.change_password(c.current_user["username"], b.get("old", ""), b.get("new", "")):
            raise ValidationError("Current password is incorrect")
        return ok()

    @app.get("/api/users")
    @login_required
    def users_list():
        return ok({"users": db.list_users(), "roles": rbac.ROLES,
                   "matrix": {r: sorted(p) for r, p in rbac.ROLE_PERMISSIONS.items()},
                   "permissions": rbac.PERMISSIONS})

    @app.post("/api/users")
    @login_required
    def users_create():
        b = body()
        role = str(b.get("role", "analyst"))
        db.create_user(b.get("username", ""), b.get("password", ""), role)
        audit("MiniSOC User Created", "Info", c.current_user["username"],
              f"Admin '{c.current_user['username']}' created user '{b.get('username', '').strip()}' "
              f"with role {rbac.ROLES.get(role, role)}")
        return ok()

    def _target_user(uid: int) -> dict:
        u = db.get_user(uid)
        if not u:
            raise ValidationError("User not found")
        return u

    def _protect_admins(u: dict, losing_admin: bool) -> None:
        if u["id"] == c.current_user["id"]:
            raise ValidationError("You cannot change, disable or delete your own account here - ask another admin.")
        if losing_admin and u["role"] == "admin" and not u["disabled"] and db.active_admin_count() <= 1:
            raise ValidationError("This is the last active administrator - create another admin first.")

    @app.put("/api/users/<int:uid>")
    @login_required
    def users_update(uid):
        b, u = body(), _target_user(uid)
        me_name = c.current_user["username"]
        if "role" in b and b["role"] != u["role"]:
            _protect_admins(u, losing_admin=b["role"] != "admin")
            db.update_user(uid, role=str(b["role"]))
            audit("MiniSOC Role Changed", "Medium", me_name,
                  f"Admin '{me_name}' changed '{u['username']}' from {rbac.ROLES.get(u['role'], u['role'])} "
                  f"to {rbac.ROLES.get(b['role'], b['role'])}")
        if "disabled" in b and bool(b["disabled"]) != bool(u["disabled"]):
            _protect_admins(u, losing_admin=bool(b["disabled"]))
            db.update_user(uid, disabled=bool(b["disabled"]))
            audit("MiniSOC User " + ("Disabled" if b["disabled"] else "Enabled"), "Medium", me_name,
                  f"Admin '{me_name}' {'disabled' if b['disabled'] else 'enabled'} user '{u['username']}'")
        if b.get("password"):
            if u["id"] == c.current_user["id"]:
                raise ValidationError("Use 'Change password' for your own account.")
            db.set_password(uid, str(b["password"]))
            audit("MiniSOC Password Reset", "Medium", me_name,
                  f"Admin '{me_name}' reset the password of '{u['username']}'")
        return ok()

    @app.delete("/api/users/<int:uid>")
    @login_required
    def users_delete(uid):
        u = _target_user(uid)
        _protect_admins(u, losing_admin=True)
        db.delete_user(uid)
        audit("MiniSOC User Deleted", "Medium", c.current_user["username"],
              f"Admin '{c.current_user['username']}' deleted user '{u['username']}'")
        return ok()

    @app.post("/api/database/<action>")
    @login_required
    def database_action(action):
        if action == "purge":
            return ok({"removed": c.purge_old_events()})
        if action == "clear":
            db.clear_table(str(body().get("table")))
            return ok()
        if action == "backup":
            dest = Path(db.path).parent / f"minisoc_backup_{time.strftime('%Y%m%d_%H%M%S')}.db"
            db.backup(dest)
            return ok({"path": str(dest)})
        return fail("Unknown action")

    app.config["MINISOC_JOBS"] = jobs
    return app


def run_server(controller, host: str = "127.0.0.1", port: int = 5000, open_browser: bool = True) -> None:
    app = create_app(controller)
    controller.run_task(controller.detect_tools)
    url = f"http://{'127.0.0.1' if host in ('0.0.0.0', '::') else host}:{port}"
    if host not in ("127.0.0.1", "localhost", "::1"):
        log.warning("MiniSOC web UI is exposed on %s - make sure this network is trusted!", host)
    print(f"\n  MiniSOC is running at  {url}\n  Press Ctrl+C to stop.\n")
    if open_browser:
        import webbrowser
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    try:
        from waitress import serve  # optional production WSGI server
        serve(app, host=host, port=port, threads=12)
    except ImportError:
        app.run(host=host, port=port, threaded=True, debug=False, use_reloader=False)

