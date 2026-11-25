# -*- coding: utf-8 -*-

import logging
import os
from logging.handlers import RotatingFileHandler


def _env_enabled(name: str, default: bool) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")


def setup_logger(node_name: str) -> logging.Logger:
    logger = logging.getLogger(node_name)
    logger.setLevel(logging.INFO)
    logger.propagate = False

    # A daemon can be re-created by tests in the same interpreter. Avoid
    # duplicate handlers and duplicated MCC traffic logs.
    if logger.handlers:
        return logger

    fmt = logging.Formatter(
        fmt="%(asctime)s | %(name)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    if _env_enabled("OVERLAY_LOG_CONSOLE", True):
        ch = logging.StreamHandler()
        ch.setFormatter(fmt)
        logger.addHandler(ch)

    log_path = os.environ.get("OVERLAY_LOG_FILE", f"logs/{node_name}.log")
    log_dir = os.path.dirname(log_path)
    if log_dir:
        os.makedirs(log_dir, exist_ok=True)
    max_bytes = max(1_000_000, int(os.environ.get("OVERLAY_LOG_MAX_BYTES", "5000000")))
    backup_count = max(1, int(os.environ.get("OVERLAY_LOG_BACKUP_COUNT", "4")))
    fh = RotatingFileHandler(
        log_path,
        maxBytes=max_bytes,
        backupCount=backup_count,
        encoding="utf-8",
    )
    fh.setFormatter(fmt)
    logger.addHandler(fh)

    return logger