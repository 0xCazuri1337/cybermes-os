"""One autonomous improvement cycle (brief §21, §30).

Order matters, and it is the order in the brief:
  inspect state -> identify weakest area -> pick highest-value task -> gate ->
  resolve conflicts -> normalise -> update db + markdown + index -> quality
  checks -> evaluation -> record what changed -> generate next tasks.

Research is delegated, not done here: this module decides WHAT is worth
knowing and verifies WHAT came back. A cycle with nothing to improve still
produces an artifact — a gap report and a run record — so "no change" is always
distinguishable from "never ran".
"""
from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from typing import Any

from . import config, evalm, pipeline, quality, retrieval, store


def _taxonomy_build(check: bool) -> int:
    """Run the taxonomy generator (write or check) as a module import.

    `tools/taxonomy/taxonomy_write.py` is the owner of the taxonomy tree;
    importing its `build()` here avoids a second, divergent spelling of the
    render path. Falls back to a non-zero error code on any exception so the
    gate can never fail open.
    """
    import importlib.util
    try:
        script = config.root() / "tools" / "taxonomy" / "taxonomy_write.py"
        spec = importlib.util.spec_from_file_location("taxonomy_write", script)
        if spec is None or spec.loader is None:
            return 2
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return int(mod.build(check))
    except Exception as e:  # noqa: BLE001
        print(f"taxonomy build failed: {type(e).__name__}: {e}")
        return 2


def projection_gates(con: sqlite3.Connection) -> dict[str, Any]:
    """The two drift gates plus stored-status equality. Never raises.

    skills: `wks.project.drift` (skills-sync --check) must be empty.
    taxonomy: `taxonomy_write --check` must return 0.
    Mirrors `tools/rerender_gate.sh`; a silent pass here would certify the
    tree clean while the agent loads yesterday's evidence.
    """
    from . import project as _project
    try:
        drift = _project.drift(con)
    except Exception as e:  # noqa: BLE001
        drift = [{"kind": "render_error", "class_id": "?",
                  "detail": f"{type(e).__name__}: {e}"}]
    tax_rc = _taxonomy_build(True)
    derived = {g["class_id"]: g["state"] for g in quality.gap_report(con)}
    stored = {r["id"]: r["status"] for r in
              con.execute("SELECT id, status FROM bug_class")}
    status_drift = sorted(cid for cid, st in derived.items()
                          if stored.get(cid) != st)
    return {
        "skills_ok": not drift,
        "skills_problems": len(drift),
        "taxonomy_ok": tax_rc == 0,
        "taxonomy_rc": tax_rc,
        "status_ok": not status_drift,
        "status_drift": status_drift,
    }


def atomic_rerender(con: sqlite3.Connection) -> dict[str, Any]:
    """Re-render every derived artifact as ONE unit, then run the gates.

    Bounded per-pass work (`max_items`) is a scheduling heuristic; the cycle
    still ends with a full refresh so `skills-sync --check` and `taxonomy
    --check` describe the tree the agent loads, not the classes the budget
    happened to touch. Order: project refresh -> taxonomy write -> status
    sync -> gates. Any residual drift is REPORTED via `gates`; the caller
    decides the exit code.
    """
    from . import project as _project
    refresh = _project.refresh_all(con)
    tax_write_rc = _taxonomy_build(False)
    synced = quality.sync_all_class_status(con)
    gates = projection_gates(con)
    return {
        "refresh": {"classes": refresh["classes"],
                    "changed": refresh["changed"],
                    "errors": refresh["errors"]},
        "taxonomy_write_rc": tax_write_rc,
        "status_synced": synced,
        "gates": gates,
    }


def run_cycle(con: sqlite3.Connection, *, max_items: int = 5) -> dict[str, Any]:
    started = datetime.now(timezone.utc)
    # Microsecond precision + a collision guard. A second-resolution key meant
    # every cycle inside one second reused the same run_key, so each cycle
    # overwrote the previous run record and the audit trail lost all but the
    # last — which is exactly the failure invariant R10 exists to prevent.
    base = started.strftime("run-%Y%m%dT%H%M%S%fZ")
    run_key = base
    n = 1
    while con.execute("SELECT 1 FROM run WHERE run_key=?", (run_key,)).fetchone():
        run_key = f"{base}-{n}"
        n += 1
    store.start_run(con, run_key)

    lines: list[str] = [f"# WKS cycle {run_key}", ""]
    changes: list[str] = []

    # 1-2. inspect + weakest area
    gaps = quality.gap_report(con)
    weakest = gaps[0] if gaps else None
    lines.append("## Inspected")
    lines.append(f"- classes: {len(gaps)}, items: "
                 f"{con.execute('SELECT count(*) n FROM item').fetchone()['n']}")
    if weakest:
        lines.append(f"- weakest: `{weakest['class_id']}` "
                     f"(priority {weakest['priority']}, missing "
                     f"{', '.join(weakest['missing']) or 'nothing'})")

    # 3. pick highest-value unfinished task
    task = store.next_task(con)
    lines.append("")
    lines.append("## Selected task")
    if task:
        lines.append(f"- `{task['task_key']}` — {task['objective']}")
        lines.append(f"  - expected artifact: {task['expected_artifact']}")
        lines.append(f"  - evidence required: {task['evidence_req']}")
        store.claim_task(con, task["task_key"], "master")
    else:
        lines.append("- none runnable; generating from measured gaps")
        pipeline.next_tasks(con)
        task = store.next_task(con)
        if task:
            lines.append(f"- `{task['task_key']}` — {task['objective']}")
            store.claim_task(con, task["task_key"], "master")

    # 4. re-gate everything (idempotent, catches regressions in existing items)
    # NOT bounded by `max_items`, deliberately. Re-gating a subset would
    # leave the rest of the corpus on whatever verdict it last had, so a
    # bounded re-gate is not a cheaper re-gate -- it is a WRONG one. The
    # bound applies to the projection passes (markdown, skills,
    # methodology), which are regenerable artifacts; the gate is the
    # corpus's correctness invariant.
    counts = quality.assess_all(con)
    promoted = counts.get("supported", 0) + counts.get("high_confidence", 0)
    if promoted:
        changes.append(f"re-gated corpus: {promoted} promoted, "
                       f"{counts.get('rejected', 0)} rejected")

    # 5. conflicts surfaced, never silently resolved
    conflicts = retrieval.open_conflicts(con)
    if conflicts:
        lines.append("")
        lines.append("## Open conflicts (unresolved, surfaced)")
        for c in conflicts[:5]:
            lines.append(f"- `{c['class_id']}` {c['topic']}: "
                         f"A: {c['claim_a'][:60]} / B: {c['claim_b'][:60]}")

    # 6-7. normalise: refresh class markdown for every class that has content.
    # A broken class must not kill the cycle, so each write is isolated.
    #
    # MEASURED 2026-10-31: `max_items` was accepted by this function and
    # applied to NOTHING. The markdown loop, the skill generator and the
    # methodology generator each processed every class in the corpus, so a
    # cycle the operator had bounded to 5 items did work proportional to
    # the whole corpus. The bound is now real: it caps the classes each
    # projection pass touches.
    written = []
    markdown_classes = [g for g in gaps if g["n_items"] > 0]
    if max_items is not None and max_items >= 0:
        markdown_classes = markdown_classes[:max_items]
    for g in markdown_classes:
        try:
            # Only count a document that actually changed. Rewriting
            # identical bytes and reporting "regenerated N documents" makes
            # every cycle look productive and hides the cycles that were not.
            if pipeline.write_class_markdown(con, g["class_id"]):
                written.append(g["class_id"])
        except Exception as e:
            lines.append(f"- markdown FAILED for {g['class_id']}: {e}")
    if written:
        changes.append(f"updated class documents: {', '.join(written)}")

    # 7b. skills are projections too; only classes with knowledge get one.
    from . import skillgen
    try:
        skill_res = skillgen.generate_all(con, limit=max_items)
        bumped = [r["class_id"] for r in skill_res if r["changed"]]
        if bumped:
            changes.append(f"updated skills: {', '.join(bumped)}")
    except Exception as e:
        lines.append(f"- skillgen FAILED: {e}")

    # 7c. Methodology is a projection of the same evidence, regenerated in the
    # same step. Left out, the hunting procedure silently drifts from the items
    # that justify it — the exact failure this evidence-derived design exists to
    # prevent.
    from . import methodgen
    try:
        meth_res = methodgen.generate_all(con, limit=max_items)
        if meth_res.get("written"):
            changes.append(f"regenerated methodology: "
                           f"{meth_res['written']} file(s)")
    except Exception as e:
        lines.append(f"- methodgen FAILED: {e}")

    # 8. retrieval index
    retrieval.rebuild_index(con)

    # 7d. atomic rerender + drift gates. Runs AFTER the bounded passes, so
    # the tree the agent loads is fully re-rendered as one unit and both
    # `skills-sync --check` and `taxonomy --check` are verified before the
    # cycle claims completion. A silent stale projection is the exact failure
    # these gates exist to prevent: `changed` reporting "nothing" while 65
    # classes still carry yesterday's skill files.
    try:
        _rr = atomic_rerender(con)
    except Exception as e:  # noqa: BLE001
        _rr = {"refresh": {"errors": [f"{type(e).__name__}: {e}"]},
               "gates": {"skills_ok": False, "skills_problems": -1,
                         "taxonomy_ok": False, "taxonomy_rc": 2,
                         "status_ok": False, "status_drift": []}}
    if _rr["refresh"]["errors"]:
        lines.append(f"- rerender errors: {'; '.join(_rr['refresh']['errors'][:3])}")
    _gates = _rr["gates"]
    if _gates["skills_ok"] and _gates["taxonomy_ok"] and _gates["status_ok"]:
        changes.append("atomic rerender: skills + taxonomy + status gates green")
    else:
        lines.append("")
        lines.append("## Projection gates FAILED (drift)")
        lines.append(f"- skills problems: {_gates['skills_problems']}")
        lines.append(f"- taxonomy rc: {_gates['taxonomy_rc']}")
        if _gates["status_drift"]:
            lines.append(f"- status drift: {', '.join(_gates['status_drift'][:10])}")

    # 9-10. quality checks + evaluation
    m = evalm.metrics(con)
    probe = evalm.retrieval_probe(con)
    lines.append("")
    lines.append("## Quality metrics")
    lines.append(f"- items: {m['items_total']} | promoted: {m['items_promoted']} "
                 f"({m['promotion_rate_pct']}%)")
    lines.append(f"- unsupported-claim rate: {m['unsupported_claim_rate_pct']}%")
    lines.append(f"- duplicate rate: {m['duplicate_rate_pct']}% | "
                 f"stale rate: {m['stale_rate_pct']}%")
    lines.append(f"- items with a disproof clause: {m['disproof_rate_pct']}%")
    lines.append(f"- blocked on single host: {m['blocked_on_single_host']}")
    lines.append(f"- classes mature: {m['classes_mature']}/{m['classes']} "
                 f"({m['class_maturity_pct']}%)")
    lines.append(f"- FP rules: {m['false_positive_rules']} | chains: {m['chains']} "
                 f"| open conflicts: {m['open_conflicts']}")
    lines.append(f"- retrieval probe hit rate: {probe['hit_rate_pct']}% "
                 f"({probe['passed']}/{probe['probes']})")

    # 11. next tasks from the NEW measured gaps
    created = pipeline.next_tasks(con)
    if created:
        changes.append(f"generated {len(created)} follow-up tasks")

    # 12. record what changed
    lines.append("")
    lines.append("## Changed this cycle")
    if changes:
        lines += [f"- {c}" for c in changes]
    else:
        lines.append("- no state change (gap report recorded above is the artifact)")

    remaining = [g["class_id"] for g in gaps if g["state"] != "mature"]
    lines.append("")
    lines.append("## Remaining gaps")
    lines.append(f"- not mature: {', '.join(remaining[:25]) or 'none'}")

    summary = "\n".join(lines)
    gates_ok = all(_gates[k] for k in ("skills_ok", "taxonomy_ok", "status_ok"))
    metrics_blob = {"metrics": m, "retrieval_probe": probe,
                    "changed": changes, "gaps": gaps,
                    "projection_gates": _gates,
                    "rerender": _rr["refresh"]}
    store.finish_run(con, run_key, summary, metrics_blob,
                     status="complete" if gates_ok else "failed")

    # Machine-readable report (§31)
    out = config.runtime_dir() /  f"{run_key}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(metrics_blob, indent=2, default=str), encoding="utf-8")
    (config.runtime_dir() /  "LATEST.md").write_text(summary, encoding="utf-8")

    if task:
        # MEASURED 2026-10-31: this finished the task with the LEGACY
        # status "doing", which `store.normalise_task_status` maps to
        # "running". A task in `running` is counted as `in_flight` by
        # `orch.scheduler.has_useful_work`, so the orchestrator's stop
        # condition could NEVER fire once a WKS cycle had run -- the
        # unattended loop would keep claiming it had work in flight that
        # was, in fact, finished.
        #
        # The cycle DID complete the task, so it says so: "completed" is
        # the terminal status, and the result records where the artifact
        # is.
        store.finish_task(
            con, task["task_key"], "completed",
            result=f"cycle {run_key} executed; see state/{run_key}.json",
        )
    con.commit()
    return {"run_key": run_key, "summary": summary, "metrics": m,
            "probe": probe, "changed": changes, "gates": _gates,
            "gates_ok": gates_ok}


def main(max_items: int = 5) -> int:
    con = store.open_db(create=True)
    r = run_cycle(con, max_items=max_items)
    print(r["summary"])
    con.close()
    return 0 if r.get("gates_ok", True) else 1


if __name__ == "__main__":
    import sys
    raise SystemExit(main(int(sys.argv[1]) if len(sys.argv) > 1 else 5))
