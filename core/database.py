"""
SQLite persistence layer.

A single connection is shared between threads and protected by a re-entrant
lock. WAL mode lets the GUI read while worker threads write.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import shutil
import sqlite3
import threading
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from core.config import DEFAULT_SETTINGS, now_str
from core.logger import get_logger

log = get_logger("database")

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    salt TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'analyst',
    created_at TEXT NOT NULL,
    last_login TEXT,
    disabled INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS network_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    protocol TEXT,
    src_ip TEXT,
    src_port INTEGER,
    dst_ip TEXT,
    dst_port INTEGER,
    length INTEGER,
    severity TEXT DEFAULT 'Info',
    description TEXT,
    source TEXT
);

CREATE TABLE IF NOT EXISTS packet_captures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT NOT NULL,
    ended_at TEXT,
    interface TEXT,
    capture_filter TEXT,
    file_path TEXT,
    packet_count INTEGER DEFAULT 0,
    status TEXT,
    summary_json TEXT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS scan_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tool TEXT NOT NULL,
    scan_type TEXT,
    target TEXT NOT NULL,
    command TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    status TEXT NOT NULL DEFAULT 'Running',
    return_code INTEGER,
    summary TEXT,
    result_json TEXT,
    raw_output TEXT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS vulnerability_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id INTEGER REFERENCES scan_results(id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    tool TEXT,
    target TEXT,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'Info',
    description TEXT,
    evidence TEXT,
    reference TEXT,
    port INTEGER,
    service TEXT
);

CREATE TABLE IF NOT EXISTS ioc_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    ioc_value TEXT NOT NULL,
    ioc_type TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_score INTEGER DEFAULT 0,
    verdict TEXT,
    confirmed_malicious INTEGER DEFAULT 0,
    sources TEXT,
    details_json TEXT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'Open',
    category TEXT,
    src_ip TEXT,
    assigned_to TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    resolved_at TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    severity TEXT NOT NULL,
    category TEXT NOT NULL,
    source_module TEXT,
    src_ip TEXT,
    dst_ip TEXT,
    description TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'New',
    count INTEGER NOT NULL DEFAULT 1,
    dedup_key TEXT,
    related_table TEXT,
    related_id INTEGER,
    incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS incident_notes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
    timestamp TEXT NOT NULL,
    author TEXT,
    note TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS monitored_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT NOT NULL UNIQUE,
    log_type TEXT DEFAULT 'auto',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_position INTEGER NOT NULL DEFAULT 0,
    last_inode INTEGER,
    added_at TEXT NOT NULL,
    last_checked TEXT,
    events_found INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS log_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    log_id INTEGER REFERENCES monitored_logs(id) ON DELETE SET NULL,
    file_path TEXT,
    line_number INTEGER,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    src_ip TEXT,
    username TEXT,
    message TEXT
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    title TEXT NOT NULL,
    file_path TEXT NOT NULL,
    report_type TEXT,
    period TEXT,
    generated_by TEXT,
    summary TEXT,
    user_id INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_netev_ts ON network_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_dedup ON alerts(dedup_key, last_seen);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON vulnerability_findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_logev_ts ON log_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_ioc_value ON ioc_analysis(ioc_value);
CREATE INDEX IF NOT EXISTS idx_scans_tool ON scan_results(tool, started_at);
"""

# Columns that may be updated through the generic update helper (prevents
# SQL injection through column names).
UPDATABLE = {
    "packet_captures": {"ended_at", "packet_count", "status", "summary_json", "file_path"},
    "scan_results": {"finished_at", "status", "return_code", "summary", "result_json", "raw_output", "command"},
    "incidents": {"title", "description", "severity", "status", "assigned_to", "updated_at", "resolved_at", "category"},
    "monitored_logs": {"enabled", "last_position", "last_inode", "last_checked", "events_found", "log_type"},
    "alerts": {"status", "incident_id", "severity"},
}

PBKDF2_ITERATIONS = 200_000


def _hash_password(password: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS).hex()


def ago(**kwargs) -> str:
    return (datetime.now() - timedelta(**kwargs)).strftime("%Y-%m-%d %H:%M:%S")


class DatabaseError(RuntimeError):
    pass


class Database:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        try:
            self.conn = sqlite3.connect(str(self.path), check_same_thread=False, timeout=30)
        except sqlite3.Error as exc:
            raise DatabaseError(f"Cannot open database {self.path}: {exc}") from exc
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            self.conn.execute("PRAGMA foreign_keys = ON")
            try:
                self.conn.execute("PRAGMA journal_mode = WAL")
            except sqlite3.Error:
                pass
        self.init_schema()

    # ------------------------------------------------------------------ core
    def init_schema(self) -> None:
        with self._lock:
            self.conn.executescript(SCHEMA)
            cols = {r[1] for r in self.conn.execute("PRAGMA table_info(users)")}
            if "disabled" not in cols:        # upgrade databases created before RBAC
                self.conn.execute("ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0")
            ts = now_str()
            self.conn.executemany(
                "INSERT OR IGNORE INTO settings(key, value, updated_at) VALUES (?,?,?)",
                [(k, v, ts) for k, v in DEFAULT_SETTINGS.items()],
            )
            self.conn.commit()
        log.info("Database ready at %s", self.path)

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self._lock:
            try:
                cur = self.conn.execute(sql, tuple(params))
                self.conn.commit()
                return cur.lastrowid
            except sqlite3.Error as exc:
                self.conn.rollback()
                log.error("SQL error: %s | %s", exc, sql)
                raise DatabaseError(str(exc)) from exc

    def executemany(self, sql: str, rows: Iterable[Iterable[Any]]) -> None:
        with self._lock:
            try:
                self.conn.executemany(sql, [tuple(r) for r in rows])
                self.conn.commit()
            except sqlite3.Error as exc:
                self.conn.rollback()
                log.error("SQL error: %s | %s", exc, sql)
                raise DatabaseError(str(exc)) from exc

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[dict]:
        with self._lock:
            try:
                return [dict(r) for r in self.conn.execute(sql, tuple(params)).fetchall()]
            except sqlite3.Error as exc:
                log.error("SQL error: %s | %s", exc, sql)
                raise DatabaseError(str(exc)) from exc

    def query_one(self, sql: str, params: Iterable[Any] = ()) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def scalar(self, sql: str, params: Iterable[Any] = (), default: Any = 0) -> Any:
        with self._lock:
            try:
                row = self.conn.execute(sql, tuple(params)).fetchone()
            except sqlite3.Error as exc:
                log.error("SQL error: %s | %s", exc, sql)
                raise DatabaseError(str(exc)) from exc
        return row[0] if row and row[0] is not None else default

    def _update(self, table: str, row_id: int, fields: dict) -> None:
        allowed = UPDATABLE[table]
        bad = set(fields) - allowed
        if bad:
            raise DatabaseError(f"Columns not updatable on {table}: {bad}")
        if not fields:
            return
        cols = ", ".join(f"{c} = ?" for c in fields)
        self.execute(f"UPDATE {table} SET {cols} WHERE id = ?", [*fields.values(), row_id])

    def read_sql_dataframe(self, sql: str, params: Iterable[Any] = ()):
        import pandas as pd
        with self._lock:
            return pd.read_sql_query(sql, self.conn, params=tuple(params))

    def close(self) -> None:
        with self._lock:
            try:
                self.conn.commit()
                self.conn.close()
            except sqlite3.Error:
                pass

    def backup(self, dest: Path | str) -> Path:
        dest = Path(dest)
        with self._lock:
            target = sqlite3.connect(str(dest))
            self.conn.backup(target)
            target.close()
        return dest

    def size_bytes(self) -> int:
        try:
            return os.path.getsize(self.path)
        except OSError:
            return 0

    # -------------------------------------------------------------- settings
    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self.query_one("SELECT value FROM settings WHERE key = ?", (key,))
        if row is None or row["value"] is None:
            return DEFAULT_SETTINGS.get(key, default) if default is None else default
        return row["value"]

    def get_int_setting(self, key: str, default: int = 0) -> int:
        try:
            return int(self.get_setting(key, str(default)))
        except (TypeError, ValueError):
            return default

    def set_setting(self, key: str, value: Any) -> None:
        self.execute(
            "INSERT INTO settings(key, value, updated_at) VALUES (?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
            (key, "" if value is None else str(value), now_str()),
        )

    def all_settings(self) -> dict:
        return {r["key"]: r["value"] for r in self.query("SELECT key, value FROM settings")}

    # ----------------------------------------------------------------- users
    def user_count(self) -> int:
        return int(self.scalar("SELECT COUNT(*) FROM users"))

    def create_user(self, username: str, password: str, role: str = "analyst") -> int:
        from core.rbac import ROLES
        if role not in ROLES:
            raise DatabaseError(f"Unknown role '{role}'. Choose one of: {', '.join(ROLES)}.")
        username = username.strip()
        if len(username) < 3:
            raise DatabaseError("Username must be at least 3 characters.")
        if self.query_one("SELECT id FROM users WHERE lower(username) = lower(?)", (username,)):
            raise DatabaseError(f"A user named '{username}' already exists.")
        if len(password) < 8:
            raise DatabaseError("Password must be at least 8 characters.")
        salt = os.urandom(16)
        return self.execute(
            "INSERT INTO users(username, password_hash, salt, role, created_at) VALUES (?,?,?,?,?)",
            (username, _hash_password(password, salt), salt.hex(), role, now_str()),
        )

    def verify_user(self, username: str, password: str) -> dict | None:
        row = self.query_one("SELECT * FROM users WHERE username = ?", (username.strip(),))
        if not row:
            _hash_password(password, b"timing-equalizer")
            return None
        expected = _hash_password(password, bytes.fromhex(row["salt"]))
        if not hmac.compare_digest(expected, row["password_hash"]):
            return None
        if row.get("disabled"):
            return None
        self.execute("UPDATE users SET last_login = ? WHERE id = ?", (now_str(), row["id"]))
        row.pop("password_hash", None)
        row.pop("salt", None)
        return row

    def change_password(self, username: str, old: str, new: str) -> bool:
        if not self.verify_user(username, old):
            return False
        if len(new) < 8:
            raise DatabaseError("New password must be at least 8 characters.")
        salt = os.urandom(16)
        self.execute("UPDATE users SET password_hash = ?, salt = ? WHERE username = ?",
                     (_hash_password(new, salt), salt.hex(), username))
        return True

    def list_users(self) -> list[dict]:
        return self.query("SELECT id, username, role, created_at, last_login, disabled FROM users ORDER BY id")

    def get_user(self, user_id: int) -> dict | None:
        return self.query_one("SELECT id, username, role, created_at, last_login, disabled FROM users WHERE id = ?",
                              (user_id,))

    def is_user_disabled(self, username: str) -> bool:
        row = self.query_one("SELECT disabled FROM users WHERE username = ?", (username.strip(),))
        return bool(row and row["disabled"])

    def active_admin_count(self) -> int:
        return int(self.scalar("SELECT COUNT(*) FROM users WHERE role = 'admin' AND disabled = 0"))

    def update_user(self, user_id: int, role: str | None = None, disabled: bool | None = None) -> None:
        from core.rbac import ROLES
        if role is not None:
            if role not in ROLES:
                raise DatabaseError(f"Unknown role '{role}'.")
            self.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
        if disabled is not None:
            self.execute("UPDATE users SET disabled = ? WHERE id = ?", (1 if disabled else 0, user_id))

    def set_password(self, user_id: int, new: str) -> None:
        if len(new) < 8:
            raise DatabaseError("Password must be at least 8 characters.")
        salt = os.urandom(16)
        self.execute("UPDATE users SET password_hash = ?, salt = ? WHERE id = ?",
                     (_hash_password(new, salt), salt.hex(), user_id))

    def delete_user(self, user_id: int) -> None:
        self.execute("DELETE FROM users WHERE id = ?", (user_id,))

    # -------------------------------------------------------- network events
    def add_network_event(self, event_type: str, protocol: str = "", src_ip: str = "", src_port=None,
                          dst_ip: str = "", dst_port=None, length=None, severity: str = "Info",
                          description: str = "", source: str = "") -> int:
        return self.execute(
            "INSERT INTO network_events(timestamp, event_type, protocol, src_ip, src_port, dst_ip, dst_port,"
            " length, severity, description, source) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (now_str(), event_type, protocol, src_ip, src_port, dst_ip, dst_port, length, severity,
             description, source),
        )

    def list_network_events(self, limit: int = 200, event_type: str | None = None) -> list[dict]:
        if event_type:
            return self.query("SELECT * FROM network_events WHERE event_type = ? ORDER BY id DESC LIMIT ?",
                              (event_type, limit))
        return self.query("SELECT * FROM network_events ORDER BY id DESC LIMIT ?", (limit,))

    # ------------------------------------------------------- packet captures
    def add_capture(self, interface: str, capture_filter: str, file_path: str, user_id=None,
                    status: str = "Running") -> int:
        return self.execute(
            "INSERT INTO packet_captures(started_at, interface, capture_filter, file_path, status, user_id)"
            " VALUES (?,?,?,?,?,?)", (now_str(), interface, capture_filter, file_path, status, user_id))

    def update_capture(self, capture_id: int, **fields) -> None:
        self._update("packet_captures", capture_id, fields)

    def list_captures(self, limit: int = 100) -> list[dict]:
        return self.query("SELECT * FROM packet_captures ORDER BY id DESC LIMIT ?", (limit,))

    # ----------------------------------------------------------------- scans
    def create_scan(self, tool: str, scan_type: str, target: str, command: str = "", user_id=None) -> int:
        return self.execute(
            "INSERT INTO scan_results(tool, scan_type, target, command, started_at, status, user_id)"
            " VALUES (?,?,?,?,?, 'Running', ?)", (tool, scan_type, target, command, now_str(), user_id))

    def finish_scan(self, scan_id: int, status: str, return_code=None, summary: str = "",
                    raw_output: str = "", result: Any = None, command: str | None = None) -> None:
        fields = {
            "finished_at": now_str(), "status": status, "return_code": return_code,
            "summary": summary, "raw_output": (raw_output or "")[-500_000:],
            "result_json": json.dumps(result, default=str) if result is not None else None,
        }
        if command is not None:
            fields["command"] = command
        self._update("scan_results", scan_id, fields)

    def get_scan(self, scan_id: int) -> dict | None:
        return self.query_one("SELECT * FROM scan_results WHERE id = ?", (scan_id,))

    def list_scans(self, tools: Iterable[str] | None = None, limit: int = 200) -> list[dict]:
        cols = "id, tool, scan_type, target, command, started_at, finished_at, status, return_code, summary"
        if tools:
            tools = list(tools)
            ph = ",".join("?" * len(tools))
            return self.query(f"SELECT {cols} FROM scan_results WHERE tool IN ({ph}) ORDER BY id DESC LIMIT ?",
                              (*tools, limit))
        return self.query(f"SELECT {cols} FROM scan_results ORDER BY id DESC LIMIT ?", (limit,))

    def delete_scan(self, scan_id: int) -> None:
        self.execute("DELETE FROM scan_results WHERE id = ?", (scan_id,))

    # -------------------------------------------------------------- findings
    def add_finding(self, scan_id, tool: str, target: str, title: str, severity: str = "Info",
                    description: str = "", evidence: str = "", reference: str = "", port=None,
                    service: str = "") -> int:
        return self.execute(
            "INSERT INTO vulnerability_findings(scan_id, timestamp, tool, target, title, severity, description,"
            " evidence, reference, port, service) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, now_str(), tool, target, title[:500], severity, description[:4000], evidence[:4000],
             reference[:1000], port, service),
        )

    def list_findings(self, scan_id: int | None = None, severity: str | None = None,
                      search: str = "", limit: int = 1000, tools: Iterable[str] | None = None) -> list[dict]:
        sql = "SELECT * FROM vulnerability_findings WHERE 1=1"
        params: list[Any] = []
        if scan_id:
            sql += " AND scan_id = ?"
            params.append(scan_id)
        if severity and severity != "All":
            sql += " AND severity = ?"
            params.append(severity)
        if tools:
            tools = list(tools)
            sql += f" AND tool IN ({','.join('?' * len(tools))})"
            params.extend(tools)
        if search:
            sql += " AND (title LIKE ? OR description LIKE ? OR target LIKE ?)"
            params.extend([f"%{search}%"] * 3)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return self.query(sql, params)

    # ------------------------------------------------------------------- IOC
    def add_ioc(self, value: str, ioc_type: str, risk_level: str, risk_score: int, verdict: str,
                confirmed: bool, sources: str, details: dict, user_id=None) -> int:
        return self.execute(
            "INSERT INTO ioc_analysis(timestamp, ioc_value, ioc_type, risk_level, risk_score, verdict,"
            " confirmed_malicious, sources, details_json, user_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (now_str(), value, ioc_type, risk_level, risk_score, verdict, int(confirmed), sources,
             json.dumps(details, default=str), user_id),
        )

    def list_iocs(self, limit: int = 300, search: str = "") -> list[dict]:
        if search:
            return self.query("SELECT * FROM ioc_analysis WHERE ioc_value LIKE ? OR verdict LIKE ?"
                              " ORDER BY id DESC LIMIT ?", (f"%{search}%", f"%{search}%", limit))
        return self.query("SELECT * FROM ioc_analysis ORDER BY id DESC LIMIT ?", (limit,))

    def get_ioc(self, ioc_id: int) -> dict | None:
        return self.query_one("SELECT * FROM ioc_analysis WHERE id = ?", (ioc_id,))

    def malicious_ips(self) -> set[str]:
        rows = self.query("SELECT DISTINCT ioc_value FROM ioc_analysis WHERE ioc_type = 'ip'"
                          " AND confirmed_malicious = 1")
        return {r["ioc_value"] for r in rows}

    # ---------------------------------------------------------------- alerts
    def insert_alert(self, severity: str, category: str, description: str, source_module: str = "",
                     src_ip: str = "", dst_ip: str = "", dedup_key: str = "", related_table: str = "",
                     related_id=None, incident_id=None) -> int:
        ts = now_str()
        return self.execute(
            "INSERT INTO alerts(timestamp, last_seen, severity, category, source_module, src_ip, dst_ip,"
            " description, dedup_key, related_table, related_id, incident_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (ts, ts, severity, category, source_module, src_ip, dst_ip, description[:2000], dedup_key,
             related_table, related_id, incident_id),
        )

    def find_alert_by_dedup(self, dedup_key: str, since: str) -> dict | None:
        return self.query_one("SELECT * FROM alerts WHERE dedup_key = ? AND last_seen >= ? AND status != 'Closed'"
                              " ORDER BY id DESC LIMIT 1", (dedup_key, since))

    def bump_alert(self, alert_id: int) -> None:
        self.execute("UPDATE alerts SET count = count + 1, last_seen = ? WHERE id = ?", (now_str(), alert_id))

    def get_alert(self, alert_id: int) -> dict | None:
        return self.query_one("SELECT * FROM alerts WHERE id = ?", (alert_id,))

    def list_alerts(self, severity: str | None = None, status: str | None = None, search: str = "",
                    limit: int = 1000, since: str | None = None) -> list[dict]:
        sql = "SELECT * FROM alerts WHERE 1=1"
        params: list[Any] = []
        if severity and severity != "All":
            sql += " AND severity = ?"
            params.append(severity)
        if status and status != "All":
            sql += " AND status = ?"
            params.append(status)
        if since:
            sql += " AND timestamp >= ?"
            params.append(since)
        if search:
            sql += " AND (description LIKE ? OR src_ip LIKE ? OR category LIKE ? OR dst_ip LIKE ?)"
            params.extend([f"%{search}%"] * 4)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return self.query(sql, params)

    def set_alert_status(self, alert_ids: Iterable[int], status: str) -> None:
        self.executemany("UPDATE alerts SET status = ? WHERE id = ?", [(status, i) for i in alert_ids])

    def link_alerts_to_incident(self, alert_ids: Iterable[int], incident_id: int) -> None:
        self.executemany("UPDATE alerts SET incident_id = ?, status = 'Acknowledged' WHERE id = ?",
                         [(incident_id, i) for i in alert_ids])

    def delete_alerts(self, alert_ids: Iterable[int]) -> None:
        self.executemany("DELETE FROM alerts WHERE id = ?", [(i,) for i in alert_ids])

    def count_new_alerts(self) -> int:
        return int(self.scalar("SELECT COUNT(*) FROM alerts WHERE status = 'New'"))

    # ------------------------------------------------------------- incidents
    def create_incident(self, title: str, severity: str, description: str = "", assigned_to: str = "",
                        category: str = "", src_ip: str = "") -> int:
        ts = now_str()
        return self.execute(
            "INSERT INTO incidents(title, description, severity, status, category, src_ip, assigned_to,"
            " created_at, updated_at) VALUES (?,?,?, 'Open', ?,?,?,?,?)",
            (title[:300], description, severity, category, src_ip, assigned_to, ts, ts))

    def update_incident(self, incident_id: int, **fields) -> None:
        fields["updated_at"] = now_str()
        if fields.get("status") == "Resolved":
            fields.setdefault("resolved_at", now_str())
        elif "status" in fields:
            fields["resolved_at"] = None
        self._update("incidents", incident_id, fields)

    def get_incident(self, incident_id: int) -> dict | None:
        return self.query_one("SELECT * FROM incidents WHERE id = ?", (incident_id,))

    def find_open_incident(self, category: str, src_ip: str, since: str) -> dict | None:
        return self.query_one(
            "SELECT * FROM incidents WHERE category = ? AND IFNULL(src_ip,'') = ? AND status != 'Resolved'"
            " AND updated_at >= ? ORDER BY id DESC LIMIT 1", (category, src_ip or "", since))

    def list_incidents(self, status: str | None = None, severity: str | None = None, search: str = "",
                       limit: int = 1000) -> list[dict]:
        sql = ("SELECT i.*, (SELECT COUNT(*) FROM alerts a WHERE a.incident_id = i.id) AS alert_count,"
               " (SELECT COUNT(*) FROM incident_notes n WHERE n.incident_id = i.id) AS note_count"
               " FROM incidents i WHERE 1=1")
        params: list[Any] = []
        if status and status != "All":
            sql += " AND i.status = ?"
            params.append(status)
        if severity and severity != "All":
            sql += " AND i.severity = ?"
            params.append(severity)
        if search:
            sql += " AND (i.title LIKE ? OR i.description LIKE ? OR i.src_ip LIKE ?)"
            params.extend([f"%{search}%"] * 3)
        sql += " ORDER BY i.id DESC LIMIT ?"
        params.append(limit)
        return self.query(sql, params)

    def delete_incident(self, incident_id: int) -> None:
        self.execute("DELETE FROM incidents WHERE id = ?", (incident_id,))

    def add_incident_note(self, incident_id: int, author: str, note: str) -> int:
        nid = self.execute("INSERT INTO incident_notes(incident_id, timestamp, author, note) VALUES (?,?,?,?)",
                           (incident_id, now_str(), author, note))
        self.execute("UPDATE incidents SET updated_at = ? WHERE id = ?", (now_str(), incident_id))
        return nid

    def list_incident_notes(self, incident_id: int) -> list[dict]:
        return self.query("SELECT * FROM incident_notes WHERE incident_id = ? ORDER BY id", (incident_id,))

    def alerts_for_incident(self, incident_id: int) -> list[dict]:
        return self.query("SELECT * FROM alerts WHERE incident_id = ? ORDER BY id DESC", (incident_id,))

    # ------------------------------------------------------------------ logs
    def add_monitored_log(self, path: str, log_type: str = "auto") -> int:
        existing = self.query_one("SELECT id FROM monitored_logs WHERE path = ?", (path,))
        if existing:
            self.execute("UPDATE monitored_logs SET enabled = 1 WHERE id = ?", (existing["id"],))
            return existing["id"]
        return self.execute("INSERT INTO monitored_logs(path, log_type, added_at) VALUES (?,?,?)",
                            (path, log_type, now_str()))

    def list_monitored_logs(self, enabled_only: bool = False) -> list[dict]:
        if enabled_only:
            return self.query("SELECT * FROM monitored_logs WHERE enabled = 1 ORDER BY id")
        return self.query("SELECT * FROM monitored_logs ORDER BY id")

    def update_monitored_log(self, log_id: int, **fields) -> None:
        self._update("monitored_logs", log_id, fields)

    def remove_monitored_log(self, log_id: int) -> None:
        self.execute("DELETE FROM monitored_logs WHERE id = ?", (log_id,))

    def purge_log_file_data(self, path: str) -> dict:
        """Delete the log events and alerts that came from one monitored file (and incidents left empty)."""
        import ntpath
        base = ntpath.basename(path.replace("/", "\\")) or path
        ev = self.scalar("SELECT COUNT(*) FROM log_events WHERE file_path = ?", (path,)) or 0
        self.execute("DELETE FROM log_events WHERE file_path = ?", (path,))
        rows = self.query("SELECT id, incident_id FROM alerts WHERE source_module = 'Log Monitor' "
                          "AND description LIKE ?", (f"%[{base}]",))
        incs = {r["incident_id"] for r in rows if r["incident_id"]}
        for r in rows:
            self.execute("DELETE FROM alerts WHERE id = ?", (r["id"],))
        removed_inc = 0
        for i in incs:
            if not self.scalar("SELECT COUNT(*) FROM alerts WHERE incident_id = ?", (i,)):
                self.execute("DELETE FROM incident_notes WHERE incident_id = ?", (i,))
                self.execute("DELETE FROM incidents WHERE id = ?", (i,))
                removed_inc += 1
        return {"events": ev, "alerts": len(rows), "incidents": removed_inc}

    def add_log_event(self, rule: str, severity: str, message: str, file_path: str = "", line_number=None,
                      src_ip: str = "", username: str = "", log_id=None) -> int:
        return self.execute(
            "INSERT INTO log_events(timestamp, log_id, file_path, line_number, rule, severity, src_ip, username,"
            " message) VALUES (?,?,?,?,?,?,?,?,?)",
            (now_str(), log_id, file_path, line_number, rule, severity, src_ip, username, message[:2000]))

    def list_log_events(self, limit: int = 1000, severity: str | None = None, search: str = "") -> list[dict]:
        sql = "SELECT * FROM log_events WHERE 1=1"
        params: list[Any] = []
        if severity and severity != "All":
            sql += " AND severity = ?"
            params.append(severity)
        if search:
            sql += " AND (message LIKE ? OR src_ip LIKE ? OR rule LIKE ? OR username LIKE ?)"
            params.extend([f"%{search}%"] * 4)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return self.query(sql, params)

    # --------------------------------------------------------------- reports
    def add_report(self, title: str, file_path: str, report_type: str, period: str, generated_by: str,
                   summary: str, user_id=None) -> int:
        return self.execute(
            "INSERT INTO reports(created_at, title, file_path, report_type, period, generated_by, summary, user_id)"
            " VALUES (?,?,?,?,?,?,?,?)", (now_str(), title, file_path, report_type, period, generated_by,
                                          summary, user_id))

    def list_reports(self) -> list[dict]:
        return self.query("SELECT * FROM reports ORDER BY id DESC")

    def delete_report(self, report_id: int, delete_file: bool = True) -> None:
        row = self.query_one("SELECT file_path FROM reports WHERE id = ?", (report_id,))
        if row and delete_file:
            try:
                Path(row["file_path"]).unlink(missing_ok=True)
            except OSError as exc:
                log.warning("Could not delete report file: %s", exc)
        self.execute("DELETE FROM reports WHERE id = ?", (report_id,))

    # ------------------------------------------------------------- dashboard
    def dashboard_stats(self) -> dict:
        since24 = ago(hours=24)
        sev_rows = self.query("SELECT severity, COUNT(*) c FROM alerts GROUP BY severity")
        sev = {r["severity"]: r["c"] for r in sev_rows}
        finding_rows = self.query("SELECT severity, COUNT(*) c FROM vulnerability_findings GROUP BY severity")
        return {
            "total_events": int(self.scalar("SELECT COUNT(*) FROM network_events"))
            + int(self.scalar("SELECT COUNT(*) FROM log_events")),
            "events_24h": int(self.scalar("SELECT COUNT(*) FROM network_events WHERE timestamp >= ?", (since24,)))
            + int(self.scalar("SELECT COUNT(*) FROM log_events WHERE timestamp >= ?", (since24,))),
            "total_alerts": sum(sev.values()),
            "alerts_by_severity": {s: sev.get(s, 0) for s in ("Critical", "High", "Medium", "Low", "Info")},
            "new_alerts": self.count_new_alerts(),
            "open_incidents": int(self.scalar("SELECT COUNT(*) FROM incidents WHERE status != 'Resolved'")),
            "suspicious_ips": self.suspicious_ips(limit=1000),
            "findings_by_severity": {r["severity"]: r["c"] for r in finding_rows},
            "scans_total": int(self.scalar("SELECT COUNT(*) FROM scan_results")),
            "iocs_total": int(self.scalar("SELECT COUNT(*) FROM ioc_analysis")),
            "malicious_iocs": int(self.scalar("SELECT COUNT(*) FROM ioc_analysis WHERE confirmed_malicious = 1")),
        }

    def suspicious_ips(self, limit: int = 20) -> list[dict]:
        return self.query(
            "SELECT src_ip AS ip, COUNT(*) AS alerts, MAX(severity) AS any_sev, MAX(last_seen) AS last_seen"
            " FROM alerts WHERE IFNULL(src_ip,'') != '' GROUP BY src_ip ORDER BY alerts DESC LIMIT ?", (limit,))

    def alerts_timeline(self, hours: int = 24) -> list[dict]:
        return self.query(
            "SELECT substr(timestamp, 1, 13) AS hour, COUNT(*) AS c FROM alerts WHERE timestamp >= ?"
            " GROUP BY hour ORDER BY hour", (ago(hours=hours),))

    def protocol_breakdown(self, hours: int = 24) -> dict:
        rows = self.query("SELECT protocol, COUNT(*) c FROM network_events WHERE timestamp >= ? AND"
                          " IFNULL(protocol,'') != '' GROUP BY protocol", (ago(hours=hours),))
        return {r["protocol"]: r["c"] for r in rows}

    # ------------------------------------------------------------ maintenance
    def purge_older_than(self, days: int) -> int:
        cutoff = ago(days=days)
        total = 0
        for table in ("network_events", "log_events"):
            with self._lock:
                cur = self.conn.execute(f"DELETE FROM {table} WHERE timestamp < ?", (cutoff,))
                total += cur.rowcount
                self.conn.commit()
        return total

    DATA_TABLES = ("incident_notes", "alerts", "incidents", "vulnerability_findings", "scan_results", "ioc_analysis",
                   "packet_captures", "network_events", "log_events", "monitored_logs", "reports")

    def reset_data(self) -> None:
        """Delete all stored security data (events, alerts, scans, ...) but keep user accounts and settings."""
        for t in self.DATA_TABLES:
            self.execute(f"DELETE FROM {t}")
        try:
            self.execute("DELETE FROM sqlite_sequence WHERE name IN (%s)" % ",".join("?" * len(self.DATA_TABLES)),
                         self.DATA_TABLES)
        except Exception:  # noqa: BLE001 - sqlite_sequence may not exist yet
            pass

    def clear_table(self, table: str) -> None:
        if table not in {"network_events", "log_events", "alerts", "ioc_analysis"}:
            raise DatabaseError("Table cannot be cleared from the UI.")
        self.execute(f"DELETE FROM {table}")


def copy_file(src: str, dst: str) -> None:
    shutil.copy2(src, dst)
