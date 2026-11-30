"""Path-portability gate. Direct-run: python eval/test_path_portability.py

Proves active modules derive paths from config at call time, so a sandboxed
or WSL tree never reads/writes the Windows host's real repository.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECK = []


def check(name, cond, detail=""):
    CHECK.append((name, bool(cond), detail))
    print(f"[{'PASS' if cond else 'FAIL'}] {name}" + (f" :: {detail}" if detail and not cond else ""))


PROBE = r'''
import json, os, sys
from pathlib import Path
from wks import config
import orch.loadplan.planner as lp
import orch.delegation.coordinator as dc
import orch.delegation.telemetry as dt
import orch.feedback.lifecycle as lf
import orch.feedback.store as fs
import orch.feedback.metrics as fm
import orch.feedback.maturation as mm
import orch.delegation.planner as dp
out = {
  "wks_root": str(config.root()),
  "default_root": str(lp._default_root()),
  "deleg_dir": str(dc._deleg_dir()),
  "telemetry": str(dt._telemetry_path()),
  "plans": str(lf._plans_dir()),
  "feedback_root": str(fs.cap_count_root()) if hasattr(fs, "cap_count_root") else "n/a",
  "loadplan_cli_telemetry": "n/a",
  "deleg_planner_root": str(dp._root()),
}
print("PROBE_JSON=" + json.dumps(out))
'''


def probe(root: Path) -> dict:
    env = dict(os.environ)
    env["WKS_ROOT"] = str(root)
    env["PYTHONPATH"] = str(ROOT)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    p = subprocess.run([sys.executable, "-B", "-c", PROBE], cwd=str(ROOT),
                       env=env, capture_output=True, text=True, timeout=60,
                       encoding="utf-8", errors="replace")
    if p.returncode != 0:
        raise RuntimeError(f"probe failed rc={p.returncode}: {p.stderr[-1200:]}")
    for line in p.stdout.splitlines():
        if line.startswith("PROBE_JSON="):
            return json.loads(line[len("PROBE_JSON="):])
    raise RuntimeError(f"no probe JSON: {p.stdout[-800:]}")


def main():
    # Static: no active production module hardcodes the host root.
    offenders = []
    for base in ("orch", "wks"):
        for f in (ROOT / base).rglob("*.py"):
            txt = f.read_text(encoding="utf-8", errors="replace")
            if "C:/Users/Administrator/.hermes/cyber" in txt:
                offenders.append(str(f.relative_to(ROOT)))
    check("no hardcoded root in active modules", not offenders, str(offenders))

    cli_src = (ROOT / "orch" / "cli.py").read_text(encoding="utf-8")
    check("demo restores prior WKS_ROOT", 'prior_root = os.environ.get("WKS_ROOT")' in cli_src
          and '"WKS_ROOT"] = "C:/Users' not in cli_src)

    with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
        ra, rb = Path(a).resolve(), Path(b).resolve()
        pa, pb = probe(ra), probe(rb)
        for key in ("wks_root", "default_root", "deleg_dir", "telemetry",
                    "plans", "deleg_planner_root"):
            check(f"{key} follows WKS_ROOT A", str(pa[key]).replace("\\", "/").startswith(
                str(ra).replace("\\", "/")), f"{key}={pa[key]} root={ra}")
        for key in ("wks_root", "default_root", "deleg_dir", "telemetry",
                    "plans", "deleg_planner_root"):
            check(f"{key} differs across roots", pa[key] != pb[key],
                  f"A={pa[key]} B={pb[key]}")
        check("relocated root is not host root",
              "/Users/Administrator/.hermes/cyber" not in pa["deleg_dir"],
              pa["deleg_dir"])

    failed = [n for n, ok, _ in CHECK if not ok]
    print(f"\nPATH PORTABILITY: {len(CHECK) - len(failed)}/{len(CHECK)} CHECKS PASS")
    if failed:
        print("FAILED:", ", ".join(failed))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
