"""
Thread-safe publish/subscribe event bus.

Worker threads publish events; subscribers that touch the GUI are invoked on
the Tk main thread through the dispatcher installed by the GUI (Tkinter is
not thread-safe, so widgets must never be touched from worker threads).
"""
from __future__ import annotations

import threading
from collections import defaultdict
from typing import Any, Callable

from core.logger import get_logger

log = get_logger("events")

# Well-known topics
ALERT_NEW = "alert.new"
ALERTS_CHANGED = "alerts.changed"
INCIDENTS_CHANGED = "incidents.changed"
TOOLS_UPDATED = "tools.updated"
SCAN_FINISHED = "scan.finished"
MONITOR_STATUS = "monitor.status"
LOG_EVENT = "log.event"
REPORTS_CHANGED = "reports.changed"


class EventBus:
    def __init__(self) -> None:
        self._subs: dict[str, list[tuple[Callable[[Any], None], bool]]] = defaultdict(list)
        self._lock = threading.Lock()
        self._ui_dispatch: Callable[[Callable[[], None]], None] | None = None

    def set_ui_dispatcher(self, dispatcher: Callable[[Callable[[], None]], None] | None) -> None:
        self._ui_dispatch = dispatcher

    def subscribe(self, topic: str, callback: Callable[[Any], None], ui: bool = True) -> None:
        with self._lock:
            self._subs[topic].append((callback, ui))

    def unsubscribe(self, topic: str, callback: Callable[[Any], None]) -> None:
        with self._lock:
            self._subs[topic] = [(c, u) for c, u in self._subs[topic] if c != callback]

    def publish(self, topic: str, payload: Any = None) -> None:
        with self._lock:
            subs = list(self._subs.get(topic, []))
        for cb, ui in subs:
            if ui and self._ui_dispatch is not None:
                self._ui_dispatch(lambda cb=cb: self._safe_call(cb, payload, topic))
            else:
                self._safe_call(cb, payload, topic)

    @staticmethod
    def _safe_call(cb, payload, topic) -> None:
        try:
            cb(payload)
        except Exception:  # noqa: BLE001 - a broken subscriber must not kill the publisher
            log.exception("Subscriber for %s failed", topic)
