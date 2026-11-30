"""Bounded, honest process execution.

This module owns the ONE place where a child process is started, waited on,
cancelled and reaped. Callers (tool adapters, the delegation coordinator)
must not open their own ``subprocess.run`` with an ad-hoc timeout: that
scatters the four failure modes this module closes:

1. ``subprocess.run(timeout=...)`` raises ``TimeoutExpired`` and DISCARDS the
   partial stdout/stderr that explains what the child did before it hung.
2. Killing only the direct child leaves grandchildren alive. On POSIX a new
   session is created and the whole process group is signalled; on Windows
   ``taskkill /T /F`` kills the tree.
3. A timeout is not an exception that callers happen to catch — it is a
   RESULT with ``ok=False, timed_out=True``. ``TimeoutExpired`` is a
   ``SubprocessError``, not a ``TimeoutError``, so a coordinator catching
   only ``TimeoutError`` mislabels a timed-out agent as a generic failure.
4. Unexpected errors are reported with their type in ``error``; nothing is
   swallowed and nothing half-done is ever returned as success.

Timeouts are configurable through the environment and clamped to a hard
range, so a caller cannot accidentally (or deliberately) disable the bound.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from typing import Any, Callable

DEFAULT_TIMEOUT = 20.0
MIN_TIMEOUT = 0.5
MAX_TIMEOUT = 900.0
ENV_TIMEOUT = "WKS_EXEC_TIMEOUT"


@dataclass
class CancellationToken:
    """Cooperative cancellation shared by a caller and a running child."""

    cancelled: bool = False
    reason: str = ""

    def cancel(self, reason: str = "cancelled by caller") -> None:
        self.cancelled = True
        self.reason = reason


def resolve_timeout(value: Any = None, *, default: float = DEFAULT_TIMEOUT,
                    env_name: str = ENV_TIMEOUT, minimum: float = MIN_TIMEOUT,
                    maximum: float = MAX_TIMEOUT) -> tuple[float, float | None]:
    """Return ``(timeout_seconds, clamped_from)``.

    Precedence: explicit value -> environment -> default. A non-numeric value
    is an error, never a silently-infinite wait. An out-of-range value is
    clamped and the original is returned so the caller can report it.
    """
    raw = value if value is not None else os.environ.get(env_name, default)
    try:
        timeout = float(raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid timeout {raw!r}: expected a number") from exc
    if timeout != timeout or timeout <= 0:  # NaN / non-positive
        raise ValueError(f"invalid timeout {raw!r}: must be a positive number")
    if timeout < minimum:
        return minimum, timeout
    if timeout > maximum:
        return maximum, timeout
    return timeout, None


def _terminate_tree(proc: subprocess.Popen) -> str:
    """Kill the child and everything it spawned; return what was attempted."""
    if proc.poll() is not None:
        return "already-exited"
    if os.name == "nt":
        try:
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"],
                           capture_output=True, text=True, timeout=15)
            return "taskkill /T /F"
        except (OSError, subprocess.SubprocessError):
            proc.kill()
            return "proc.kill fallback"
    try:
        os.killpg(proc.pid, getattr(sys.modules.get("signal"), "SIGKILL", 9))
        return "killpg SIGKILL"
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
        return "proc.kill fallback"


def run_bounded(argv: list[str], *, timeout: Any = None,
                cwd: Any = None, env: dict[str, str] | None = None,
                stdin_data: str | None = None, cancel: CancellationToken | None = None,
                max_output: int = 200_000, label: str = "") -> dict[str, Any]:
    """Run ``argv`` under a hard, configurable bound.

    The returned dict always has the same shape. ``ok`` is True only when the
    process exited 0, was not timed out/cancelled and raised no error. Partial
    output from a killed process is retained. ``stderr_tail`` is kept short
    for reporting while ``stderr`` is bounded by ``max_output``.
    """
    if not argv:
        return {"ok": False, "error": "empty argv", "argv": [], "label": label,
                "timed_out": False, "cancelled": False, "returncode": None,
                "stdout": "", "stderr": "", "duration_ms": 0.0}
    resolved, clamped_from = resolve_timeout(timeout)
    start = time.time()
    popen_kw: dict[str, Any] = {
        "stdout": subprocess.PIPE, "stderr": subprocess.PIPE,
        "text": True, "errors": "replace", "cwd": str(cwd) if cwd else None,
        "env": env,
    }
    if os.name == "nt":
        popen_kw["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kw["start_new_session"] = True
    stdout = stderr = ""
    timed_out = cancelled = False
    error = ""
    rc: int | None = None
    kill_action = ""
    proc: subprocess.Popen | None = None
    watcher: threading.Thread | None = None

    try:
        proc = subprocess.Popen([str(a) for a in argv], **popen_kw)
    except (OSError, ValueError) as exc:
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                "argv": [str(a) for a in argv], "label": label,
                "timed_out": False, "cancelled": False, "returncode": None,
                "stdout": "", "stderr": "", "duration_ms": round((time.time() - start) * 1000, 2),
                "timeout_s": resolved, "timeout_clamped_from": clamped_from}

    if cancel is not None:
        def _watch() -> None:
            # Poll instead of Event.wait so cancellation is observed even if
            # the child finishes between checks; a short cadence keeps the
            # bound honest without spinning.
            deadline = time.time() + resolved
            while time.time() < deadline and proc.poll() is None:
                if cancel.cancelled:
                    _terminate_tree(proc)
                    return
                time.sleep(0.05)

        watcher = threading.Thread(target=_watch, daemon=True)
        watcher.start()

    try:
        stdout, stderr = proc.communicate(
            input=stdin_data, timeout=resolved if cancel is None else max(resolved, 0.1))
        rc = proc.returncode
        if cancel is not None and cancel.cancelled:
            cancelled = True
    except subprocess.TimeoutExpired as exc:
        timed_out = True
        # TimeoutExpired carries the bytes/text the child produced before it
        # hung. Keep them: they are the only evidence of what it was doing.
        out = exc.stdout or ""
        err = exc.stderr or ""
        stdout = out.decode("utf-8", "replace") if isinstance(out, bytes) else str(out)
        stderr = err.decode("utf-8", "replace") if isinstance(err, bytes) else str(err)
        kill_action = _terminate_tree(proc)
        try:
            out2, err2 = proc.communicate(timeout=10)
            out2 = (out2.decode("utf-8", "replace") if isinstance(out2, bytes) else (out2 or ""))
            err2 = (err2.decode("utf-8", "replace") if isinstance(err2, bytes) else (err2 or ""))
            # communicate() can return the same buffered bytes that
            # TimeoutExpired already carried; do not count them twice.
            if out2 and not stdout.endswith(out2):
                stdout += out2
            if err2 and not stderr.endswith(err2):
                stderr += err2
        except (subprocess.TimeoutExpired, OSError):
            pass  # tree was killed; do not block the caller forever
        rc = proc.returncode
        error = f"timeout after {resolved:g}s (kill: {kill_action})"
    except OSError as exc:
        error = f"{type(exc).__name__}: {exc}"
        kill_action = _terminate_tree(proc)
        try:
            proc.communicate(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass
    finally:
        if watcher is not None:
            watcher.join(timeout=1)

    stdout = stdout[:max_output]
    stderr = stderr[:max_output]
    ok = (not timed_out and not cancelled and not error
          and rc == 0 and proc is not None)
    return {
        "ok": ok,
        "timed_out": timed_out,
        "cancelled": cancelled,
        "cancel_reason": cancel.reason if (cancel and cancelled) else "",
        "returncode": rc,
        "stdout": stdout,
        "stderr": stderr,
        "stderr_tail": stderr[-2000:],
        "error": error,
        "kill_action": kill_action,
        "argv": [str(a) for a in argv],
        "label": label,
        "timeout_s": resolved,
        "timeout_clamped_from": clamped_from,
        "duration_ms": round((time.time() - start) * 1000, 2),
    }


def call_bounded(fn: Callable[..., Any], *, timeout: Any = None,
                 args: tuple = (), kwargs: dict[str, Any] | None = None,
                 label: str = "") -> dict[str, Any]:
    """Call a Python function under a wall-clock bound.

    A timed-out worker is a DAEMON thread and cannot be forcibly cancelled in
    CPython. The result therefore says so explicitly (``worker_may_still_be_running``)
    and is NEVER marked successful. Callers that need hard cancellation must
    use ``run_bounded`` with a subprocess instead.
    """
    resolved, clamped_from = resolve_timeout(timeout)
    box: "queue.Queue[dict]" = __import__("queue").Queue(maxsize=1)
    start = time.time()

    def _worker() -> None:
        try:
            box.put({"value": fn(*args, **(kwargs or {})), "error": ""})
        except BaseException as exc:  # noqa: BLE001 - report, never swallow
            box.put({"value": None,
                     "error": f"{type(exc).__name__}: {exc}"})

    worker = threading.Thread(target=_worker, daemon=True, name=f"bounded:{label or 'call'}")
    worker.start()
    try:
        res = box.get(timeout=resolved)
        error = res["error"]
        return {
            "ok": not error, "timed_out": False, "cancelled": False,
            "worker_may_still_be_running": False, "value": res["value"],
            "error": error, "label": label, "timeout_s": resolved,
            "timeout_clamped_from": clamped_from,
            "duration_ms": round((time.time() - start) * 1000, 2),
        }
    except __import__("queue").Empty:
        return {
            "ok": False, "timed_out": True, "cancelled": False,
            "worker_may_still_be_running": True, "value": None,
            "error": (f"call exceeded {resolved:g}s; the worker may still be "
                      f"running and may still write — no success may be inferred"),
            "label": label, "timeout_s": resolved,
            "timeout_clamped_from": clamped_from,
            "duration_ms": round((time.time() - start) * 1000, 2),
        }
