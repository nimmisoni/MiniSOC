"""
Real-time log file monitoring with Watchdog (polling fallback).

Monitored paths can be single files or directories (all *.log / log-like
files inside a directory are watched, non-recursively). Read positions are
persisted in the monitored_logs table, so restarting MiniSOC continues where
it stopped and log rotation (file shrinks / inode changes) is handled.
"""
from __future__ import annotations

import os
import queue
import threading
import time
from pathlib import Path

from core.config import severity_rank
from core.event_manager import LOG_EVENT, MONITOR_STATUS
from core.log_analyzer import LogAnalyzer, LogFinding
from core.logger import get_logger

log = get_logger("logmonitor")

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    HAVE_WATCHDOG = True
except ImportError:  # pragma: no cover - depends on environment
    HAVE_WATCHDOG = False
    FileSystemEventHandler = object  # type: ignore[assignment,misc]

MAX_INITIAL_READ = 5 * 1024 * 1024
LOG_SUFFIXES = (".log", ".txt", ".csv", ".json")


def _looks_like_log(p: Path) -> bool:
    n = p.name.lower()
    return p.is_file() and (n.endswith(LOG_SUFFIXES) or "log" in n or n in ("syslog", "messages", "secure",
                                                                                "auth", "kern"))


class _Handler(FileSystemEventHandler):  # type: ignore[misc]
    def __init__(self, q: queue.Queue):
        super().__init__()
        self.q = q

    def on_modified(self, event):  # noqa: D401
        if not event.is_directory:
            self.q.put(event.src_path)

    def on_created(self, event):
        if not event.is_directory:
            self.q.put(event.src_path)


class LogMonitor:
    def __init__(self, controller):
        self.c = controller
        self.db = controller.db
        self._queue: queue.Queue = queue.Queue()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._observer = None
        self.analyzer = self._new_analyzer()
        self.errors: dict[str, str] = {}
        self.mode = "stopped"
        self.lines_processed = 0
        self._file_lock = threading.Lock()

    def _new_analyzer(self) -> LogAnalyzer:
        return LogAnalyzer(self.db.get_int_setting("bruteforce_threshold", 5),
                           self.db.get_int_setting("bruteforce_window_seconds", 300),
                           self.db.get_int_setting("http_404_threshold", 20))

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    # --------------------------------------------------------- path mgmt
    def expand_paths(self) -> list[tuple[dict, Path]]:
        """Return (monitored_log_row, file_path) for every file to watch."""
        result = []
        for row in self.db.list_monitored_logs(enabled_only=True):
            p = Path(row["path"])
            if p.is_dir():
                try:
                    for child in sorted(p.iterdir()):
                        if _looks_like_log(child):
                            result.append((row, child))
                except OSError as exc:
                    self.errors[str(p)] = str(exc)
            elif p.exists():
                result.append((row, p))
            else:
                self.errors[str(p)] = "File does not exist"
        return result

    # ---------------------------------------------------------- lifecycle
    def start(self) -> str:
        if self.running:
            return self.mode
        self._stop.clear()
        self.errors.clear()
        self.analyzer = self._new_analyzer()
        self._positions: dict[str, int] = {}
        self._inodes: dict[str, int] = {}
        for row in self.db.list_monitored_logs(enabled_only=True):
            self._positions[row["path"]] = row["last_position"] or 0
            if row["last_inode"]:
                self._inodes[row["path"]] = row["last_inode"]
        self.mode = "polling"
        if HAVE_WATCHDOG:
            try:
                self._observer = Observer()
                handler = _Handler(self._queue)
                dirs = set()
                for row in self.db.list_monitored_logs(enabled_only=True):
                    p = Path(row["path"])
                    d = p if p.is_dir() else p.parent
                    if d.exists():
                        dirs.add(str(d))
                for d in dirs:
                    self._observer.schedule(handler, d, recursive=False)
                self._observer.daemon = True
                self._observer.start()
                self.mode = "watchdog"
            except Exception as exc:  # noqa: BLE001
                log.warning("Watchdog unavailable, using polling: %s", exc)
                self._observer = None
        self._thread = threading.Thread(target=self._loop, name="LogMonitor", daemon=True)
        self._thread.start()
        log.info("Log monitoring started (%s)", self.mode)
        self.c.events.publish(MONITOR_STATUS, {"module": "logs", "running": True, "mode": self.mode})
        return self.mode

    def stop(self) -> None:
        self._stop.set()
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=3)
            except Exception:  # noqa: BLE001
                pass
            self._observer = None
        if self._thread:
            self._thread.join(timeout=5)
        self._thread = None
        self.mode = "stopped"
        log.info("Log monitoring stopped")
        self.c.events.publish(MONITOR_STATUS, {"module": "logs", "running": False, "mode": self.mode})

    def _loop(self) -> None:
        last_poll = 0.0
        while not self._stop.is_set():
            try:
                changed = self._queue.get(timeout=1.0)
            except queue.Empty:
                changed = None
            try:
                if changed is not None or time.time() - last_poll > 5:
                    last_poll = time.time()
                    self._scan_all()
            except Exception:  # noqa: BLE001
                log.exception("Log monitor iteration failed")
            # drain duplicates
            while not self._queue.empty():
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    break

    def _scan_all(self) -> None:
        for row, path in self.expand_paths():
            if self._stop.is_set():
                return
            self._read_new(row, path)

    # ------------------------------------------------------------ reading
    def _read_new(self, row: dict, path: Path) -> None:
        key = str(path)
        with self._file_lock:
            try:
                st = path.stat()
            except OSError as exc:
                self.errors[key] = str(exc)
                return
            pos = self._positions.get(key, 0)
            inode = getattr(st, "st_ino", 0)
            if self._inodes.get(key) not in (None, inode) or st.st_size < pos:
                log.info("Log rotation detected for %s", key)
                pos = 0
            if pos == 0 and st.st_size > MAX_INITIAL_READ:
                pos = st.st_size - MAX_INITIAL_READ
            if st.st_size == pos:
                return
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    fh.seek(pos)
                    findings: list[LogFinding] = []
                    line_no = 0
                    while True:
                        line = fh.readline()
                        if not line:
                            break
                        if not line.endswith("\n"):
                            # incomplete line - wait for the writer to finish it
                            break
                        line_no += 1
                        pos = fh.tell()
                        findings.extend(self.analyzer.analyze_line(line, key, None))
                    self.lines_processed += line_no
            except PermissionError:
                self.errors[key] = "Permission denied (run as root or add your user to the 'adm' group)"
                return
            except OSError as exc:
                self.errors[key] = str(exc)
                return
            self.errors.pop(key, None)
            self._positions[key] = pos
            self._inodes[key] = inode
            if str(path) == row["path"]:
                self.db.update_monitored_log(row["id"], last_position=pos, last_inode=inode,
                                             last_checked=time.strftime("%Y-%m-%d %H:%M:%S"))
            else:
                self.db.update_monitored_log(row["id"], last_checked=time.strftime("%Y-%m-%d %H:%M:%S"))
        if findings:
            self.handle_findings(findings, row["id"])

    def handle_findings(self, findings: list[LogFinding], log_id=None) -> dict:
        counts: dict[str, int] = {}
        for f in findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            try:
                self.db.add_log_event(f.rule, f.severity, f.message, f.file_path, f.line_number, f.src_ip,
                                      f.username, log_id)
            except Exception:  # noqa: BLE001
                log.exception("Failed to store log event")
            if severity_rank(f.severity) >= severity_rank("Medium"):
                self.c.alerts.raise_alert(
                    f.severity, f.rule,
                    f"{f.message[:300]} [{os.path.basename(f.file_path or '')}]",
                    "Log Monitor", src_ip=f.src_ip)
        if log_id:
            try:
                self.db.execute("UPDATE monitored_logs SET events_found = events_found + ? WHERE id = ?",
                                (len(findings), log_id))
            except Exception:  # noqa: BLE001
                pass
        self.c.events.publish(LOG_EVENT, counts)
        return counts

    def analyze_file_once(self, path: str) -> dict:
        """One-off full analysis of a file (used by 'Analyze File' button)."""
        analyzer = self._new_analyzer()
        findings = analyzer.analyze_file(path)
        counts = self.handle_findings(findings)
        return {"findings": len(findings), "by_severity": counts}
