"""SQLite transaction and contention policy (stdlib only).

This module owns the connection/transaction rules that used to be repeated
ad-hoc across ``wks.store`` and ``orch.store``:

* a single ``connect`` sets a bounded busy timeout, an explicit
  ``isolation_level=None`` (so a transaction boundary is always deliberate),
  WAL for concurrent readers + one writer, and foreign keys;
* ``atomic`` is a context manager that COMMITs only on normal exit and
  ROLLBACKs on ANY exception, re-raising it — no error is swallowed;
* ``retry_on_locked`` retries ONLY transient ``database is locked`` / ``busy``
  errors, with bounded exponential backoff, and re-raises every other error
  on the first call.

All limits are configurable through the environment and clamped to a hard
range, so a caller cannot turn the retry policy into an unbounded hang.
The canonical database is never opened by importing this module.
"""
from __future__ import annotations

import os
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ENV_BUSY_MS = "WKS_SQLITE_BUSY_MS"
ENV_RETRIES = "WKS_SQLITE_RETRIES"
MIN_BUSY_MS, MAX_BUSY_MS = 100, 120_000
MIN_RETRIES, MAX_RETRIES = 0, 20
DEFAULT_BUSY_MS = 30_000
DEFAULT_RETRIES = 6
_LOCK_WORDS = ("locked", "busy")


def _clamp_int(raw: Any, *, minimum: int, maximum: int, default: int,
               env_name: str) -> tuple[int, int | None]:
    value = raw if raw is not None else os.environ.get(env_name, default)
    try:
        n = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid {env_name}={value!r}: expected an integer") from exc
    if n < minimum:
        return minimum, n
    if n > maximum:
        return maximum, n
    return n, None


def busy_timeout_ms(value: Any = None) -> tuple[int, int | None]:
    return _clamp_int(value, minimum=MIN_BUSY_MS, maximum=MAX_BUSY_MS,
                      default=DEFAULT_BUSY_MS, env_name=ENV_BUSY_MS)


def retry_count(value: Any = None) -> tuple[int, int | None]:
    return _clamp_int(value, minimum=MIN_RETRIES, maximum=MAX_RETRIES,
                      default=DEFAULT_RETRIES, env_name=ENV_RETRIES)


@dataclass
class ConnectionPolicy:
    busy_ms: int = DEFAULT_BUSY_MS
    journal_mode: str = "WAL"
    foreign_keys: bool = True
    applied_journal_mode: str = ""


def connect(path: str | Path, *, policy: ConnectionPolicy | None = None,
            timeout: float | None = None, create: bool = True) -> tuple[sqlite3.Connection, ConnectionPolicy]:
    """Open a connection with an explicit, inspectable policy.

    ``create=False`` opens read-only (``mode=ro``), so a reader cannot mutate
    the corpus even by accident. The journal-mode result is recorded in the
    returned policy: a host that refuses WAL gets plain journals and the
    caller can see it instead of assuming concurrent writes are supported.
    """
    pol = policy or ConnectionPolicy()
    if create:
        con = sqlite3.connect(str(path), timeout=(timeout or pol.busy_ms / 1000),
                              isolation_level=None)
    else:
        con = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True,
                              timeout=(timeout or pol.busy_ms / 1000),
                              isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute(f"PRAGMA busy_timeout={int(pol.busy_ms)}")
    try:
        mode = con.execute(f"PRAGMA journal_mode={pol.journal_mode}").fetchone()[0]
    except sqlite3.DatabaseError:
        mode = con.execute("PRAGMA journal_mode").fetchone()[0]
    pol.applied_journal_mode = str(mode)
    if pol.foreign_keys:
        con.execute("PRAGMA foreign_keys=ON")
    return con, pol


@contextmanager
def atomic(con: sqlite3.Connection, *, immediate: bool = True):
    """One deliberate write transaction. Rollback and re-raise on ANY error."""
    con.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield con
    except BaseException:
        try:
            con.execute("ROLLBACK")
        except sqlite3.Error:
            pass  # preserve the ORIGINAL exception; it is the useful one
        raise
    else:
        con.execute("COMMIT")


def is_locked(exc: BaseException) -> bool:
    return (isinstance(exc, sqlite3.OperationalError)
            and any(w in str(exc).lower() for w in _LOCK_WORDS))


def retry_on_locked(fn: Callable[[], Any], *, attempts: Any = None,
                    base_delay: float = 0.05, max_delay: float = 2.0,
                    label: str = "") -> tuple[Any, int]:
    """Run ``fn``; retry only transient lock/busy errors.

    Returns ``(value, attempts_used)``. Every other exception propagates on
    the first call, so a schema bug cannot hide behind a retry loop. When the
    budget is exhausted the last lock error is raised with its count.
    """
    n, clamped_from = retry_count(attempts)
    last: sqlite3.OperationalError | None = None
    for i in range(1, n + 1):
        try:
            return fn(), i
        except sqlite3.OperationalError as exc:
            if not is_locked(exc):
                raise
            last = exc
            if i < n:
                time.sleep(min(max_delay, base_delay * (2 ** (i - 1))))
    raise sqlite3.OperationalError(
        f"{label or 'write'} still locked after {n} attempt(s)"
        + (f" (requested {clamped_from} clamped)" if clamped_from is not None else "")
        + f": {last}") from last
