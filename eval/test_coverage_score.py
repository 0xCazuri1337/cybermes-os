"""Fixture tests for the deterministic 8-layer coverage scorer (plan E1, F2).

The scorer is never told a grade: it is given a tree and re-derives every
layer from real files, parsed artifacts, executable gate functions and SQLite
state. No expected value is tied to the live tree; the fixtures are fixed and
self-contained. The `stub` fixture is the adversarial case from the
independent gate review (F4): every source file contains only the tokens an
old substring grep wanted and every artifact is empty or token-only. It must
score below 100 and the CLI must exit non-zero.

Fixtures:
  * empty   -> 0/800   (nothing to inspect)
  * partial -> strictly between 0 and 800, with a mix of full/partial/empty
               layers (built from a declared artifact manifest)
  * full    -> 800/800 (real source and parsed artifacts in the fixture)
  * stub    -> token-only source + empty artifacts, MUST be refused

Asserted properties:
  * the CLI exits 0 IFF a fixture scores exactly 100;
  * per-layer grades are derived from artifacts, proved by removing artifacts
    from the full fixture and watching only the affected checks/layers move;
  * run standalone on the live tree the scorer still prints an INTERNALLY
    CONSISTENT score (no historical number is asserted for the live tree).
"""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Import at module scope: if the scorer is missing this is the expected RED
# failure for this test file.
from eval import coverage_score as cs  # noqa: E402

FAILURES: list[str] = []
PASSES = 0


def check(name: str, cond: bool, detail: str = "") -> None:
    global PASSES
    if cond:
        PASSES += 1
        print(f"  [PASS] {name}")
    else:
        FAILURES.append(f"{name}: {detail}")
        print(f"  [FAIL] {name}  {detail}")


# ---------------------------------------------------------------------------
# Full fixture material: REAL files copied from the project tree. A behavioral
# scorer loads gate functions from these files, so token stubs cannot stand in.
# ---------------------------------------------------------------------------
SPEC_FILES: dict[str, str] = {
    rel: (ROOT / rel).read_text(encoding="utf-8", errors="replace")
    for rel in cs.INSPECTED_FILES
}

# Adversarial material: every needle the old substring scorer looked for, and
# nothing else. No executable definitions, no non-empty JSON records.
STUB_FILES: dict[str, str] = {
    "orch/engagement.py":
        "# ARTIFACTS gate\n# refuse the run when there is no engagement\n",
    "orch/authz.py":
        "NEVER_PERMITTED AuthorizationContext OFFENSIVE_KINDS\n",
    "routes.jsonl":
        '{"method":"GET","path":"/x","object":"o","owner":"owner_id",'
        '"auth":"session","anonymous":401}\n',
    "model.json": '{"endpoints":[],"sources":[],"sinks":[]}\n',
    "orch/js_harvest.py": "# JS endpoint literal harvest\n",
    "orch/js_analyze.py": "# source-to-sink analysis\n",
    "orch/hypothesis.py":
        "GENERATORS = ('distinct_error','dual_path','state_jump',"
        "'bundle_claim','anon_data_class')\n"
        "# a differential is required; disproof mandatory; "
        "origins: surface|knowledge|finding|research|agent\n",
    "orch/campaign.py": "claim_lease coverage attestation\n",
    "orch/policy.py": "safe_proof\n",
    "orch/hunt_exec.py": "probe_differential\n",
    "orch/proof.py": "verification_tier independent\n",
    "orch/receipts.py": "lease_token\n",
    "orch/provenance.py": "provenance_correction\n",
    "orch/reportgate7.py": "runnable_poc\n",
    "orch/verify_artifacts.py": "verify_report\n",
    "reporting/report-structure.md": "# Report structure\n",
    "orch/reportgen.py":
        "NOT independently verified ASSERTED_VS_VERIFIED\n",
    "PORTFOLIO.md": "# Portfolio\n",
    "PORTFOLIO.json": "[]\n",
    "orch/mutate.py": "enqueue follow_up proof\n",
    "orch/campaign_next.py": "tick consumes mutate queue\n",
}

# Tables the scorer probes via count()/columns(), with a real row. Evidence
# carries a full sha256 so the value-level check is exercised too.
EVIDENCE_SHA = "a" * 64

# Every DB table the scorer probes via count()/columns(), with the columns
# its checks require. One nullable row per table is enough to make count>0.
FULL_TABLES: dict[str, str] = {
    "hunt_authorization": "id INTEGER",
    "scope_grant": "id INTEGER",
    "surface_node": "id INTEGER",
    "surface_edge": "id INTEGER",
    "hypothesis": "id INTEGER, disproof TEXT, differential TEXT",
    "task": "id INTEGER",
    "agent_run": "id INTEGER",
    "checkpoint": "id INTEGER",
    "task_dep": "id INTEGER",
    "evidence": "id INTEGER, sha256 TEXT",
    "tool_attempt": "id INTEGER",
    "finding_transition": "id INTEGER",
    "revalidation_queue": "id INTEGER",
    "gate_fingerprint": "id INTEGER",
    "report_gate7_answer": "id INTEGER",
}

# Partial fixture: withhold routes/model/JS, campaign, proof/receipts,
# renderer/PORTFOLIO and both loop files; drop surface_edge and the
# differential column from the DB. The remaining artifacts are a real subset,
# so the grade must be a genuine mix of full/partial/empty layers.
PARTIAL_OMIT_FILES = frozenset({
    "routes.jsonl", "model.json", "orch/js_harvest.py", "orch/js_analyze.py",
    "orch/campaign.py", "orch/proof.py", "orch/receipts.py",
    "orch/reportgen.py", "PORTFOLIO.md", "PORTFOLIO.json",
    "orch/mutate.py", "orch/campaign_next.py",
})

# Declared artifact -> check mapping for the partial fixture. Expected pass
# is derived from what we deliberately included, NOT from a remembered score.
# Checks absent from this map default to False (fixture has no such artifact).
PARTIAL_EXPECT: dict[str, bool] = {
    "engagement file gate": True,
    "closed authorization vocabulary": True,
    "hunt_authorization rows": True,
    "scope_grant rows": True,
    "surface_node rows": True,
    "surface_edge rows": False,
    "routes.jsonl model fields": False,
    "model.json + JS harvest/analyze": False,
    "hypothesis rows": True,
    "disproof + five origins": True,
    "written differential column": False,
    "five generators + required differential": True,
    "task + agent_run ledger": True,
    "checkpoint + task_dep queue": True,
    "authorization gate on dispatch": True,
    "claim-lease + coverage + attestation": False,
    "evidence with sha256": True,
    "tool_attempt ledger": True,
    "ad-hoc differential proof": True,
    "two-tier proof + receipts + independent verifier": False,
    "finding_transition ledger": True,
    "revalidation_queue + gate state": True,
    "provenance_correction guard": True,
    "report gate + stored answers": True,
    "deterministic artifact verifier": True,
    "report structure document": True,
    "renderer + asserted/verified labels + PORTFOLIO": False,
    "mutate enqueues follow-up": False,
    "campaign tick consumes mutation": False,
}


def _write_files(dest: Path, files: dict[str, str],
                 omit: frozenset[str] = frozenset()) -> None:
    for rel, text in files.items():
        if rel in omit:
            continue
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8")


def _write_db(dest: Path, tables: dict[str, str]) -> None:
    db = dest / cs.DB_REL
    db.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db)
    try:
        for name, schema in tables.items():
            con.execute('CREATE TABLE "%s" (%s)' % (name, schema))
            con.execute('INSERT INTO "%s" DEFAULT VALUES' % name)
        if "sha256" in tables.get("evidence", ""):
            con.execute("UPDATE evidence SET sha256=?", (EVIDENCE_SHA,))
        con.commit()
    finally:
        con.close()


def make_empty(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)


def make_full(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    _write_files(dest, SPEC_FILES)
    _write_db(dest, FULL_TABLES)


def make_partial(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    _write_files(dest, SPEC_FILES, omit=PARTIAL_OMIT_FILES)
    tables = dict(FULL_TABLES)
    del tables["surface_edge"]                          # no surface_edge rows
    tables["hypothesis"] = "id INTEGER, disproof TEXT"  # no differential col
    _write_db(dest, tables)


def make_stub(dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    _write_files(dest, STUB_FILES)
    _write_db(dest, FULL_TABLES)


def expected_points(expect: dict[str, bool]) -> tuple[int, dict[str, int]]:
    """Derive expected points from the declared artifact map + scorer weights."""
    by_layer: dict[str, int] = {}
    total = 0
    for layer in cs.LAYERS:
        earned = sum(c.points for c in layer.checks
                     if expect.get(c.name, False))
        by_layer[layer.key] = earned
        total += earned
    return total, by_layer


def run_cli(fixture: Path, *, use_root_env: bool = False,
            json_out: bool = False) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if use_root_env:
        env["WKS_ROOT"] = str(fixture)
    else:
        env.pop("WKS_ROOT", None)
    cmd = [sys.executable, "-B", "-m", "eval.coverage_score"]
    if not use_root_env:
        cmd += ["--root", str(fixture)]
    if json_out:
        cmd += ["--json"]
    return subprocess.run(cmd, cwd=str(ROOT), env=env,
                          capture_output=True, text=True, timeout=120)


def main() -> int:
    base = Path(tempfile.mkdtemp(prefix="cov-score-"))
    try:
        empty = base / "empty"
        full = base / "full"
        partial = base / "partial"
        stub = base / "stub"
        make_empty(empty)
        make_full(full)
        make_partial(partial)
        make_stub(stub)
        max_points = 100 * len(cs.LAYERS)

        print("F1 empty fixture scores 0")
        r_empty = cs.score(empty)
        check("empty total is 0", r_empty.total_points == 0,
              str(r_empty.total_points))
        check("empty still reports all layers",
              len(r_empty.layers) == len(cs.LAYERS),
              str(len(r_empty.layers)))
        check("empty fraction is 0.0", r_empty.total == 0.0,
              str(r_empty.total))

        print("\nF2 full fixture scores 100")
        r_full = cs.score(full)
        check("full total is max", r_full.total_points == max_points,
              f"{r_full.total_points}/{max_points}")
        check("every layer at 1.0",
              all(layer.points == 100 for layer in r_full.layers),
              str({l.key: l.points for l in r_full.layers}))

        print("\nF3 partial fixture is self-contained and genuinely partial")
        r_part = cs.score(partial)
        check("partial is strictly between 0 and max",
              0 < r_part.total_points < max_points,
              f"{r_part.total_points}/{max_points}")
        check("partial demonstrates full/partial/empty layers",
              any(l.points == 100 for l in r_part.layers)
              and any(0 < l.points < 100 for l in r_part.layers)
              and any(l.points == 0 for l in r_part.layers),
              str({l.key: l.points for l in r_part.layers}))
        exp_total, exp_layers = expected_points(PARTIAL_EXPECT)
        check("partial total derived from artifact manifest",
              r_part.total_points == exp_total,
              f"got={r_part.total_points} expected_from_artifacts={exp_total}")
        got_layers = {l.key: l.points for l in r_part.layers}
        check("partial per-layer grades derived from artifacts",
              got_layers == exp_layers,
              f"got={got_layers} expected_from_artifacts={exp_layers}")

        print("\nF4 grades come from artifacts, not cached by fixture name")
        # Start from the full fixture, remove one artifact at a time and watch
        # ONLY the corresponding check/layer move -- no hardcoded score.
        tampered = base / "tampered"
        shutil.copytree(full, tampered)
        (tampered / "routes.jsonl").unlink()
        r_t1 = cs.score(tampered)
        p1 = r_t1.layer("P1")
        check("removing routes.jsonl fails its named check",
              not dict((n, p) for n, _, p in p1.checks)[
                  "routes.jsonl model fields"],
              "check still reported passed")
        check("removing routes.jsonl drops P1 below full",
              p1.points < 100, str(p1.points))
        check("removing routes.jsonl leaves other layers unchanged",
              all(l.points == 100 for l in r_t1.layers if l.key != "P1"),
              str({l.key: l.points for l in r_t1.layers}))
        check("and the total falls below max", r_t1.total_points < max_points,
              str(r_t1.total_points))

        db_tamper = base / "db_tamper"
        shutil.copytree(full, db_tamper)
        con = sqlite3.connect(db_tamper / cs.DB_REL)
        try:
            con.execute("DELETE FROM surface_edge")
            con.commit()
        finally:
            con.close()
        r_t2 = cs.score(db_tamper)
        check("deleting surface_edge rows fails its named check",
              not dict((n, p) for n, _, p in r_t2.layer("P1").checks)[
                  "surface_edge rows"], "check still reported passed")
        check("DB-backed checks are re-derived too",
              r_t2.total_points < max_points, str(r_t2.total_points))

        print("\nF5 CLI exits 0 only when a fixture scores exactly 100")
        runs = {
            "empty": run_cli(empty),
            "partial": run_cli(partial),
            "full": run_cli(full),
            "stub": run_cli(stub),
        }
        check("CLI non-zero on empty", runs["empty"].returncode != 0,
              f"rc={runs['empty'].returncode}")
        check("CLI non-zero on partial", runs["partial"].returncode != 0,
              f"rc={runs['partial'].returncode}")
        check("CLI zero on full", runs["full"].returncode == 0,
              f"rc={runs['full'].returncode} out={runs['full'].stdout[:200]}")
        check("CLI non-zero on stub artifacts", runs["stub"].returncode != 0,
              f"rc={runs['stub'].returncode} out={runs['stub'].stdout[:200]}")
        check("CLI prints per-layer detail and total",
              "P0 authorization" in runs["full"].stdout
              and "TOTAL" in runs["full"].stdout,
              runs["full"].stdout[:300])

        print("\nF6 standalone live-tree run prints an internally consistent score")
        live = run_cli(ROOT, json_out=True)  # WKS_ROOT unset -> default root
        check("standalone scorer produces output",
              live.returncode in (0, 1) and bool(live.stdout.strip()),
              f"rc={live.returncode} err={live.stderr[:200]}")
        if live.returncode in (0, 1) and live.stdout.strip():
            try:
                data = json.loads(live.stdout)
            except json.JSONDecodeError as exc:
                data = None
                check("standalone JSON decodes", False, str(exc))
            if data is not None:
                check("standalone JSON decodes", True)
                mx = data["max_points"]
                tp = data["total_points"]
                check("max_points matches layer count",
                      mx == 100 * len(data["layers"]), str(mx))
                check("fraction equals points/max",
                      abs(data["total"] - tp / mx) < 1e-12,
                      f"total={data['total']} points={tp}/{mx}")
                check("percent equals rounded fraction",
                      data["percent"] == round(data["total"] * 100),
                      str(data["percent"]))
                check("layer scores equal layer points/100",
                      all(abs(l["score"] - l["points"] / 100) < 1e-12
                          for l in data["layers"]), "inconsistent layer score")
                check("layer points sum to total",
                      sum(l["points"] for l in data["layers"]) == tp,
                      f"{sum(l['points'] for l in data['layers'])} != {tp}")
                check("check weights sum to 100 per layer",
                      all(sum(c["points"] for c in l["checks"]) == 100
                          for l in data["layers"]), "bad weight sum")
                check("standalone exit code follows its own total",
                      (live.returncode == 0) == (tp == mx),
                      f"rc={live.returncode} total={tp}/{mx}")

        print("\nF7 adversarial stub artifacts are refused (review F4)")
        r_stub = cs.score(stub)
        check("stub fixture is below max", r_stub.total_points < max_points,
              f"{r_stub.total_points}/{max_points}")
        check("stub fixture cannot score even half",
              r_stub.total_points < max_points // 2,
              f"{r_stub.total_points}/{max_points}")
        failing = {
            name for layer in r_stub.layers for name, _, passed in layer.checks
            if not passed
        }
        check("stub fixture fails JSON/structure checks",
              {"routes.jsonl model fields", "model.json + JS harvest/analyze",
               "renderer + asserted/verified labels + PORTFOLIO",
               "deterministic artifact verifier"} <= failing,
              str(sorted(failing)))
        check("stub fixture fails at least 8 of the 24 checks",
              len(failing) >= 8, f"failing={len(failing)}")
    finally:
        shutil.rmtree(base, ignore_errors=True)

    print()
    if FAILURES:
        print(f"COVERAGE SCORE: *** {len(FAILURES)} FAILED")
        for failure in FAILURES:
            print(f"  - {failure}")
        return 1
    print(f"COVERAGE SCORE: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
