"""Operational logging for the V3 runtime.

Loggers are namespaced under ``cybermes``. Nothing here writes into the V2 tree:
the file handler is only installed when a V3 log path is supplied.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path
from typing import Optional

ROOT_LOGGER = "cybermes"
_LOG_FORMAT = "%(asctime)s %(levelname)-8s %(name)s %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S%z"

_CONFIGURED = False


def get_logger(name: str = "") -> logging.Logger:
    """Return a namespaced logger (``cybermes.<name>``)."""
    if not name:
        return logging.getLogger(ROOT_LOGGER)
    if name.startswith(ROOT_LOGGER + "."):
        return logging.getLogger(name)
    return logging.getLogger(f"{ROOT_LOGGER}.{name}")


def configure(
    level: int | str = logging.INFO,
    log_file: Optional[str | os.PathLike] = None,
    force: bool = False,
) -> logging.Logger:
    """Install one stream handler and, optionally, one V3 file handler.

    Safe to call repeatedly: existing handlers are left alone unless ``force``.
    """
    global _CONFIGURED
    logger = logging.getLogger(ROOT_LOGGER)
    logger.setLevel(level if isinstance(level, int) else str(level).upper())

    if _CONFIGURED and not force:
        return logger

    if force:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()

    formatter = logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT)

    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    logger.addHandler(stream)

    if log_file:
        path = Path(log_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(path, encoding="utf-8")
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    logger.propagate = False
    _CONFIGURED = True
    return logger


def reset() -> None:
    """Remove all handlers (test helper)."""
    global _CONFIGURED
    logger = logging.getLogger(ROOT_LOGGER)
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
        handler.close()
    _CONFIGURED = False
