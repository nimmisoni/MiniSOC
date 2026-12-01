"""
Application controller - the single object shared by every GUI page.

GUI  ->  AppController  ->  ToolManager / integrations / analyzers  ->  SQLite
                         ->  AlertEngine -> EventBus -> GUI refresh
"""
from __future__ import annotations

import os
from pathlib import Path
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from typing import Any, Callable

from core.alert_engine import AlertEngine
from core.config import DB_PATH, ensure_dirs
from core.database import Database
from core.event_manager import TOOLS_UPDATED, EventBus
from core.log_monitor import LogMonitor
from core.logger import get_logger, setup_logging
from core.scheduler import Scheduler
from core.tool_manager import ToolManager
from core.validators import target_in_scope

log = get_logger("controller")


class AppController:
    def __init__(self, db_path=DB_PATH):
        ensure_dirs()
        setup_logging()
        log.info("=== MiniSOC starting ===")
        self.db = Database(db_path)
        self.events = EventBus()
        self.tools = ToolManager(self.db)
        self.alerts = AlertEngine(self.db, self.events)
        self.executor = ThreadPoolExecutor(max_workers=8, thread_name_prefix="minisoc-worker")
        self.current_user: dict | None = None
        self._ui_dispatch: Callable[[Callable[[], None]], None] | None = None
        self._shutdown = threading.Event()

        # Lazily-imported heavy modules
        from core.scan_service import ScanService
        from integrations.ioc_engine import IOCAnalyzer
        from integrations.network_capture import NetworkMonitor
        from integrations.tshark_integration import TSharkIntegration
        from integrations.intel_feeds import IntelFeeds
        self.feeds = IntelFeeds()
        self.scans = ScanService(self)
        self.ioc = IOCAnalyzer(self)
        self.network = NetworkMonitor(self)
        self.tshark = TSharkIntegration(self.tools)
        self.log_monitor = LogMonitor(self)
        self._reset_data_if_requested()
        self._purge_files_if_requested()
        if os.environ.get("MINISOC_NO_LOGMON") != "1":
            self.log_monitor.start()          # always on - no Start/Stop needed

        self.scheduler = Scheduler()
        self.scheduler.every(6 * 3600, self.detect_tools, "tool re-detection")
        self.scheduler.every(24 * 3600, self.purge_old_events, "event retention")
        self.scheduler.every(6 * 3600, self.update_feeds, "threat feed refresh")
        self.scheduler.start()
        if os.environ.get("MINISOC_NO_FEEDS") != "1":
            self.executor.submit(self.update_feeds)

    def _purge_files_if_requested(self) -> None:
        """If database/PURGE_LOG_FILES exists: delete events/alerts of the log files listed in it, then remove it."""
        from core.config import DATABASE_DIR
        marker = DATABASE_DIR / "PURGE_LOG_FILES"
        if not marker.exists():
            return
        try:
            for line in marker.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    log.info("Purged data of %s: %s", line.strip(), self.db.purge_log_file_data(line.strip()))
            marker.unlink()
        except Exception:  # noqa: BLE001
            log.exception("Log file purge failed")

    def _reset_data_if_requested(self) -> None:
        """If database/RESET_DATA exists: back up the DB, delete all stored security data, remove the marker."""
        from core.config import DATABASE_DIR
        marker = DATABASE_DIR / "RESET_DATA"
        if not marker.exists():
            return
        try:
            import contextlib
            import time as _t
            _nullctx = contextlib.nullcontext
            import sqlite3
            dest = sqlite3.connect(str(DATABASE_DIR / f"minisoc_backup_{_t.strftime('%Y%m%d_%H%M%S')}.db"))
            with self.db._lock if hasattr(self.db, "_lock") else _nullctx():
                self.db.conn.backup(dest)            # consistent copy, including data still in the WAL file
            dest.close()
            self.db.reset_data()
            marker.unlink()
            log.info("All stored security data was reset (backup kept in %s)", DATABASE_DIR)
        except Exception:  # noqa: BLE001
            log.exception("Data reset failed")

    # ------------------------------------------------------------ users
    @property
    def user_id(self):
        return self.current_user["id"] if self.current_user else None

    @property
    def analyst(self) -> str:
        if self.current_user:
            return self.current_user["username"]
        return self.db.get_setting("analyst_name", "SOC Analyst")

    # --------------------------------------------------------- threading
    def set_ui_dispatcher(self, dispatcher: Callable[[Callable[[], None]], None]) -> None:
        self._ui_dispatch = dispatcher
        self.events.set_ui_dispatcher(dispatcher)

    def ui(self, fn: Callable, *args, **kwargs) -> None:
        """Run fn on the GUI thread (or directly when no GUI is attached)."""
        if self._ui_dispatch is None:
            fn(*args, **kwargs)
        else:
            self._ui_dispatch(lambda: fn(*args, **kwargs))

    def run_task(self, fn: Callable[..., Any], *args, on_done: Callable[[Any], None] | None = None,
                 on_error: Callable[[Exception], None] | None = None, **kwargs) -> Future | None:
        """Execute fn in the worker pool; callbacks run on the GUI thread."""
        if self._shutdown.is_set():
            return None

        def wrapper():
            try:
                result = fn(*args, **kwargs)
            except Exception as exc:  # noqa: BLE001
                log.exception("Background task %s failed", getattr(fn, "__name__", fn))
                if on_error:
                    self.ui(on_error, exc)
                return None
            if on_done:
                self.ui(on_done, result)
            return result

        return self.executor.submit(wrapper)

    def update_feeds(self, force: bool = False, log_fn=None) -> dict:
        try:
            return self.feeds.update(force=force, log_fn=log_fn)
        except Exception:  # noqa: BLE001
            log.exception("Feed update failed")
            return {}

    def watchlist(self) -> set[str]:
        return self.db.malicious_ips() | self.feeds.ip_watchlist()

    # ------------------------------------------------------------- tools
    def detect_tools(self):
        status = self.tools.detect_all()
        self.events.publish(TOOLS_UPDATED, status)
        return status

    # ------------------------------------------------------------ scope
    def scope_entries(self) -> list[str]:
        raw = self.db.get_setting("authorized_scope", "") or ""
        return [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    def check_scope(self, target: str) -> tuple[bool, str]:
        scope = self.scope_entries()
        if not scope:
            return True, "No authorized scope configured - explicit confirmation required."
        if target_in_scope(target, scope):
            return True, "Target is inside the authorized scope."
        return False, ("Target is OUTSIDE the authorized scope defined in Settings > Authorized Scope. "
                       "Scan blocked.")

    def record_authorization(self, target: str, tool: str) -> None:
        log.warning("AUTHORIZATION: user=%s confirmed authorization to scan %s with %s",
                    self.analyst, target, tool)
        self.db.add_network_event("scan_authorization", description=f"{self.analyst} confirmed authorization "
                                  f"to run {tool} against {target}", source="user")

    # ------------------------------------------------------- maintenance
    def purge_old_events(self) -> int:
        days = self.db.get_int_setting("event_retention_days", 90)
        if days <= 0:
            return 0
        n = self.db.purge_older_than(days)
        log.info("Purged %d events older than %d days", n, days)
        return n

    def shutdown(self) -> None:
        if self._shutdown.is_set():
            return
        self._shutdown.set()
        log.info("Shutting down MiniSOC ...")
        for step, fn in (("network monitor", self.network.stop), ("tshark", self.tshark.stop),
                         ("log monitor", self.log_monitor.stop), ("scans", self.scans.cancel_web),
                         ("nmap", self.scans.nmap.cancel), ("harvester", self.scans.harvester.cancel),
                         ("tools", self.tools.kill_all), ("scheduler", self.scheduler.stop)):
            try:
                fn()
            except Exception:  # noqa: BLE001
                log.exception("Error stopping %s", step)
        self.executor.shutdown(wait=False, cancel_futures=True)
        self.db.close()
        log.info("=== MiniSOC stopped ===")
