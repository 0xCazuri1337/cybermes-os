"""Bounded-executor gate. Direct-run: python eval/test_executor_bounded.py

Proves the executor contract without touching the canonical database:
configurable/clamped timeouts, hard kill with process-tree cleanup, partial
output retention, cooperative cancellation, structured error propagation, and
the central rule that a timed-out or failed run is NEVER reported successful.
"""
import os
import pathlib
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from orch.process import CancellationToken, call_bounded, resolve_timeout, run_bounded  # noqa: E402

PY = sys.executable
FIXTURE = ROOT / "eval" / "fixtures" / "bounded_slow.py"
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail and not cond else ""))


def main():
    # 1. Bound resolution: configurable, clamped, validated.
    t, clamped = resolve_timeout(9999)
    check("upper clamp", t == 900 and clamped == 9999, f"t={t} clamped={clamped}")
    t, clamped = resolve_timeout(0.01)
    check("lower clamp", t == 0.5 and clamped == 0.01, f"t={t} clamped={clamped}")
    old = os.environ.get("WKS_EXEC_TIMEOUT")
    os.environ["WKS_EXEC_TIMEOUT"] = "7"
    try:
        t, clamped = resolve_timeout()
        check("env override", t == 7.0 and clamped is None, f"t={t}")
    finally:
        if old is None:
            os.environ.pop("WKS_EXEC_TIMEOUT", None)
        else:
            os.environ["WKS_EXEC_TIMEOUT"] = old
    try:
        resolve_timeout("not-a-number")
        check("non-numeric rejected", False)
    except ValueError:
        check("non-numeric rejected", True)

    # 2. Honest success and honest non-zero.
    ok = run_bounded([PY, "-c", "print('OK')"], timeout=5, label="ok")
    check("clean success", ok["ok"] and ok["returncode"] == 0 and "OK" in ok["stdout"], str(ok)[:200])
    bad = run_bounded([PY, "-c", "import sys; print('BAD'); sys.exit(3)"], timeout=5, label="rc3")
    check("non-zero is not success", (not bad["ok"]) and bad["returncode"] == 3, str(bad)[:200])

    # 3. Timeout: hard bound, partial stdout/stderr kept, never success.
    # 2s rather than 1s: a loaded CI host may not schedule the child before
    # the first short bound, which would lose its first flush.
    to = run_bounded([PY, str(FIXTURE), "slow"], timeout=2.0, label="slow")
    check("timeout classified", to["timed_out"] and to["error"].startswith("timeout"), str(to)[:300])
    check("timeout never ok", to["ok"] is False)
    check("partial stdout kept", "PARTIAL_OUTPUT_MARKER" in to["stdout"], repr(to["stdout"][:120]))
    check("partial stderr kept", "PARTIAL_STDERR_MARKER" in to["stderr"], repr(to["stderr"][:120]))
    check("bound respected", to["duration_ms"] < 6000, f"{to['duration_ms']}ms")

    # 4. Cooperative cancellation is a first-class result.
    token = CancellationToken()
    threading = __import__("threading")
    threading.Timer(0.4, token.cancel, args=("test cancel",)).start()
    ca = run_bounded([PY, str(FIXTURE), "slow"], timeout=10, cancel=token, label="cancel")
    check("cancellation classified", ca["cancelled"] and not ca["ok"], str(ca)[:200])
    check("cancel reason propagated", ca["cancel_reason"] == "test cancel", ca["cancel_reason"])

    # 5. Process-tree cleanup: a grandchild must not survive the kill.
    with tempfile.TemporaryDirectory() as td:
        marker = pathlib.Path(td) / "grandchild"
        tr = run_bounded([PY, str(FIXTURE), "tree", str(marker)], timeout=1.0, label="tree")
        check("tree parent timed out", tr["timed_out"], str(tr)[:200])
        time.sleep(2.0)
        check("grandchild killed with tree", not marker.exists(),
              f"marker={marker.exists()} kill={tr['kill_action']}")

    # 6. In-process calls: honest about what cannot be cancelled.
    slow_call = call_bounded(lambda: time.sleep(10), timeout=0.5, label="call")
    check("in-process timeout honest", slow_call["timed_out"] and not slow_call["ok"]
          and slow_call["worker_may_still_be_running"], str(slow_call)[:250])
    boom = call_bounded(lambda: (_ for _ in ()).throw(ValueError("boom")), timeout=5, label="boom")
    check("exception propagated as error", (not boom["ok"])
          and "ValueError" in boom["error"] and "boom" in boom["error"], str(boom)[:200])

    # 7. Adapters route through the shared runner (no private ad-hoc timeout).
    tools_src = (ROOT / "orch" / "tools.py").read_text(encoding="utf-8")
    check("curl adapter uses run_bounded", "run_bounded(cmd" in tools_src)
    check("wsl adapter uses run_bounded", "run_bounded(argv" in tools_src)
    coord_src = (ROOT / "orch" / "delegation" / "coordinator.py").read_text(encoding="utf-8")
    check("coordinator uses run_bounded", "run_bounded(" in coord_src)
    check("no hardcoded coordinator root", 'C:/Users/Administrator/.hermes/cyber' not in coord_src)

    failed = [n for n, ok_, _ in CHECKS if not ok_]
    print(f"\nEXECUTOR BOUNDED: {len(CHECKS) - len(failed)}/{len(CHECKS)} CHECKS PASS")
    if failed:
        print("FAILED:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
