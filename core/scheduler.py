"""
Background maintenance scheduler.

Uses the `schedule` library when installed, otherwise a tiny built-in
interval scheduler with the same behaviour.
"""
from __future__ import annotations

import threading
import time
from typing import Callable

from core.logger import get_logger

log = get_logger("scheduler")

try:
    import schedule as _schedule  # type: ignore
    HAVE_SCHEDULE = True
except ImportError:
    HAVE_SCHEDULE = False


class Scheduler:
    def __init__(self) -> None:
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._jobs: list[list] = []          # fallback: [interval, next_run, func, name]
        self._sched = _schedule.Scheduler() if HAVE_SCHEDULE else None

    def every(self, seconds: int, func: Callable[[], None], name: str = "") -> None:
        def safe():
            try:
                func()
            except Exception:  # noqa: BLE001
                log.exception("Scheduled job %s failed", name or func)
        if self._sched is not None:
            self._sched.every(seconds).seconds.do(safe)
        else:
            self._jobs.append([seconds, time.time() + seconds, safe, name])

    def start(self) -> None:
        if self._thread:
            return
        self._thread = threading.Thread(target=self._loop, name="Scheduler", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop.wait(1.0):
            if self._sched is not None:
                self._sched.run_pending()
            else:
                now = time.time()
                for job in self._jobs:
                    if now >= job[1]:
                        job[1] = now + job[0]
                        job[2]()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
