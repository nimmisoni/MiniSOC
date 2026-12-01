"""Application logging (rotating file + console)."""
from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler

from core.config import LOGS_DIR, ensure_dirs

_CONFIGURED = False
LOG_FILE = LOGS_DIR / "minisoc.log"


def setup_logging(level: int = logging.INFO) -> logging.Logger:
    global _CONFIGURED
    root = logging.getLogger("minisoc")
    if _CONFIGURED:
        return root
    ensure_dirs()
    root.setLevel(level)
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s",
                            datefmt="%Y-%m-%d %H:%M:%S")
    fh = RotatingFileHandler(LOG_FILE, maxBytes=2_000_000, backupCount=5, encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(fh)
    ch = logging.StreamHandler()
    ch.setFormatter(fmt)
    ch.setLevel(logging.WARNING)
    root.addHandler(ch)
    root.propagate = False
    _CONFIGURED = True
    return root


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"minisoc.{name}")
