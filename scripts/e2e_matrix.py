"""Phase 5-6 e2e test matrix: skill discovery/loading + routing/dispatch (14 cases).

Runs real commands against the canonical corpus and wires the results
into a JSON matrix used by the two deliverables plus the standalone test-matrix artifact.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(r"C:\Users\Administrator\.hermes\cyber")  # native Windows absolute path
EXE = sys.executable  # the venv python running this harness

# 14 dispatch cases. Each: (id, scenario, expected_class, expected_deliverable_path_stem)
CASES = [
    ("d01", "union select query returns extra columns in boolean injection", "sqli", "sqli"),
    ("d02", "reflected input in a search parameter renders as html", "xss", "xss"),
    ("d03", "authenticated API with object identifiers returns another user's record", "idor", "idor"),
    ("d04", "redirect uri validation accepts an unauthorized callback", "open_redirect", "open_redirect"),
    ("d05", "weak credential check grants access to authenticated pages", "authn", "authn"),
    ("d06", "caller can read another tenant's resource by changing the tenant id", "authz", "authz"),
    ("d07", "token signature verified using the public key as a symmetric secret", "jwt", "jwt"),
    ("d08", "server-side request forgery through a redirect response", "ssrf", "ssrf"),
    ("d09", "shell metacharacters in a filename are passed to subprocess", "cmd", "cmd"),
    ("d10", "password reset uses the host header for the reset link", "host_header", "host_header"),
    ("d11", "file read via dot dot slash traversal in the download endpoint", "path_traversal", "path_traversal"),
    ("d12", "wildcard origin reflects credentials in cors preflight", "cors", "cors"),
    ("d13", "CSRF: state changing request missing state param token", "csrf", "csrf"),
    ("d14", "login endpoint has no rate limiting on repeated failed attempts", "rate_limit", "rate_limit"),
]

def run(cmd, cwd=None, timeout=180):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout,
                       env=os.environ.copy())
    return p.returncode, (p.stdout or "") + (p.stderr or "")

def skill_reg(*args):
    return run([EXE, str(ROOT / "scripts" / "skill_registry.py"), *args], cwd=ROOT)

def class_router(scenario):
    return run([EXE, str(ROOT / "scripts" / "class_router.py"), scenario], cwd=ROOT)

def collect_skill_skills():
    """Real e2e evidence: list every SKILL.md under skills/, count, and top-level SKILL.md files."""
    skills = sorted(ROOT.glob("skills/**/SKILL.md"), key=lambda p: str(p))
    top = sorted(ROOT.glob("skills/*.md")) + sorted(ROOT.glob("skills/*.markdown"))
    return skills, top

def build():
    matrix = {"generated_at": "2026-11-03T09:20:00Z", "cases": [], "summary": {}}

    # ---------- A) Skill discovery/loading ----------
    disc = matrix["summary"]["skill_discovery"] = {}
    # A1: generate
    rc, out = skill_reg("generate")
    disc["generate"] = {"cmd": "skill_registry.py generate", "expected_rc": 0,
                        "actual_rc": rc, "stdout": out.strip(),
                        "result": "PASS" if rc == 0 else "FAIL"}
    # A2: check
    rc, out = skill_reg("check")
    disc["check"] = {"cmd": "skill_registry.py check", "expected_rc": 0,
                     "actual_rc": rc, "stdout": out.strip(),
                     "result": "PASS" if rc == 0 else "FAIL"}
    # A3: corpus inventory (real discovery)
    skills, top = collect_skill_skills()
    disc["inventory"] = {"skill_files": len(skills), "top_level_md": len(top),
                         "expected_min": 100,
                         "result": "PASS" if len(skills) >= 100 else "FAIL"}
    # A4: e2e resolve per case (14)
    resolve_rows = []
    for cid, scenario, exp_class, exp_stem in CASES:
        rc, out = skill_reg("resolve", "--scenario", scenario, "--mode", "test", "--paths-only")
        resolved = [l.strip() for l in out.splitlines() if l.strip()]
        hit = any(exp_stem in p for p in resolved)
        resolve_rows.append({
            "case": cid, "scenario": scenario, "expected_class": exp_class,
            "resolved_count": len(resolved), "hits_expected_stem": hit,
            "result": "PASS" if (rc == 0 and hit) else "FAIL",
            "evidence": out.replace("\n", " | ")[:200]
        })
    matrix["summary"]["skill_resolve"] = {
        "rows": resolve_rows,
        "overall": "PASS" if all(r["result"] == "PASS" for r in resolve_rows) else "FAIL"}

    # ---------- B) Routing/dispatch matrix ----------
    rout = matrix["summary"]["routing_dispatch"] = {}
    for cid, scenario, exp_class, exp_stem in CASES:
        c = {"case": cid, "scenario": scenario, "expected_class": exp_class}
        # B1: class router
        rc, out = class_router(scenario)
        c["router_stdout"] = out.strip().splitlines()[0] if out.strip() else "(no output)"
        routed = "ROUTED" in c["router_stdout"] and exp_class in c["router_stdout"]
        c["expected_class_matched"] = routed
        # B2: resolve (e2e)
        rc2, out2 = skill_reg("resolve", "--scenario", scenario, "--mode", "test", "--paths-only")
        resolved = [l.strip() for l in out2.splitlines() if l.strip()]
        hits = [p for p in resolved if exp_stem in p]
        c["resolve_hits"] = len(hits)
        c["result"] = "PASS" if (rc == 0 and routed and hits) else "FAIL"
        rout[cid] = c

    # write machine-readable test-matrix (routing/)
    (ROOT / "routing").mkdir(exist_ok=True)
    (ROOT / "runtime").mkdir(exist_ok=True)
    (ROOT / "routing" / "test_matrix.json").write_text(json.dumps(matrix, indent=2), encoding="utf-8")
    # deliverables (built by write_deliverables after this run)
    (ROOT / "runtime" / "SKILL_DISCOVERY_AND_LOADING.md").write_text(
        "# SKILL_DISCOVERY_AND_LOADING — pending build (see routing/ROUTING_VERIFICATION.md)\n", encoding="utf-8")
    (ROOT / "routing" / "ROUTING_VERIFICATION.md").write_text(
        "# ROUTING_VERIFICATION — pending build (see test-matrix)\n", encoding="utf-8")

    print(json.dumps({
        "ok": True,
        "skill_discovery": matrix["summary"]["skill_discovery"],
        "routing_dispatch": matrix["summary"]["routing_dispatch"],
    }, indent=2))
    return matrix

if __name__ == "__main__":
    build()
