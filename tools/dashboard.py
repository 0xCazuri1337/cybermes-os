#!/usr/bin/env python3
"""Generate a read-only HTML dashboard for the Hermes Cyber project.

No server, no network, no credentials. The canonical SQLite database is opened
in read-only mode. Gate commands are optional (--skip-gates) and run with a
bounded timeout. Every metric carries its source in the provenance table.

Usage:
    python3 tools/dashboard.py                     # reports/dashboard.html
    python3 tools/dashboard.py --skip-gates
    python3 tools/dashboard.py --out reports/dashboard.html --json
"""
from __future__ import annotations

import argparse
import html
import json
import os
import re
import sqlite3
import subprocess
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DB = ROOT / "db" / "wks.db"
GEN_AT = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
PROVENANCE: list[tuple[str, str]] = []


def esc(value) -> str:
    return html.escape(str(value if value is not None else "n/a"), quote=True)


def connect_ro() -> sqlite3.Connection:
    """Read-only connection; never creates or writes the canonical database."""
    if not DB.is_file():
        raise SystemExit(f"canonical database not found: {DB}")
    con = sqlite3.connect(DB.resolve().as_uri() + "?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def scalar(con, sql: str, params=()):
    try:
        row = con.execute(sql, params).fetchone()
        return row[0] if row else None
    except sqlite3.Error:
        return None


def distribution(con, table: str, column: str, limit: int = 12) -> list[tuple[str, int]]:
    """Safe column/table names only from this module's own call sites."""
    sql = f'SELECT "{column}" AS k, COUNT(*) AS n FROM "{table}" GROUP BY k ORDER BY n DESC LIMIT ?'
    try:
        return [(str(r["k"]), int(r["n"])) for r in con.execute(sql, (limit,))]
    except sqlite3.Error:
        return []


def note(name: str, source: str):
    PROVENANCE.append((name, source))


def run_gate(cmd: list[str], timeout: int = 90):
    env = dict(os.environ, WKS_ROOT=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
    try:
        p = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True,
                           text=True, timeout=timeout)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except (subprocess.TimeoutExpired, OSError) as exc:
        return None, str(exc)


def gate_metrics(skip: bool) -> dict:
    if skip:
        return {"score": "not run", "score_total": None, "audit": "not run", "audit_ok": None}
    code, out = run_gate([sys.executable, "-m", "eval.coverage_score"])
    total = None
    m = re.search(r"TOTAL\s+(\d+)/(\d+)", out)
    if m:
        total = f"{m.group(1)}/{m.group(2)} = {int(m.group(1)) / max(1, int(m.group(2))):.0%}"
    acode, _ = run_gate([sys.executable, "-m", "orch.cli", "audit"])
    note("Coverage score", "python3 -m eval.coverage_score (subprocess, bounded)")
    note("Self-audit", "python3 -m orch.cli audit (exit code)")
    return {"score": total or f"exit {code}", "score_total": total,
            "audit": "PASS" if acode == 0 else f"exit {acode}", "audit_ok": acode == 0}


def collect(skip_gates: bool) -> dict:
    global GEN_AT
    GEN_AT = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    PROVENANCE.clear()
    gates = gate_metrics(skip_gates)
    con = connect_ro()
    d: dict = {"gates": gates, "generated": GEN_AT, "db": str(DB)}
    try:
        # --- knowledge -----------------------------------------------------
        d["tables"] = int(scalar(con, "SELECT COUNT(*) FROM sqlite_master WHERE type='table'") or 0)
        d["items"] = int(scalar(con, "SELECT COUNT(*) FROM item") or 0)
        d["item_states"] = distribution(con, "item", "status")
        d["classes"] = int(scalar(con, "SELECT COUNT(*) FROM bug_class") or 0)
        d["class_states"] = distribution(con, "bug_class", "status")
        d["quality_rows"] = int(scalar(con, "SELECT COUNT(*) FROM quality") or 0)
        d["quality_states"] = distribution(con, "quality", "validation_state")
        d["dims_states"] = distribution(con, "quality", "dims_state")
        d["quality_mean"] = round(float(scalar(con, "SELECT AVG(score) FROM quality") or 0), 3)
        d["quality_zero_computed"] = int(scalar(con,
            "SELECT COUNT(*) FROM quality WHERE dims_state='COMPUTED' AND "
            "source_credibility=0 AND technical_specificity=0 AND evidence_strength=0 AND "
            "reproducibility=0 AND corroboration=0 AND practical_usefulness=0 AND recency=0 AND "
            "internal_consistency=0 AND real_world_demo=0 AND limitations_documented=0") or 0)
        d["sources"] = int(scalar(con, "SELECT COUNT(*) FROM source") or 0)
        d["hosts"] = int(scalar(con, "SELECT COUNT(DISTINCT host) FROM source") or 0)
        d["items_no_source"] = int(scalar(con,
            "SELECT COUNT(*) FROM item i WHERE NOT EXISTS "
            "(SELECT 1 FROM item_source s WHERE s.item_id=i.id)") or 0)
        d["top_classes"] = list(con.execute(
            "SELECT class_id, COUNT(*) n FROM item GROUP BY class_id ORDER BY n DESC LIMIT 10"))
        d["top_hosts"] = list(con.execute(
            "SELECT host, COUNT(*) n FROM source GROUP BY host ORDER BY n DESC LIMIT 10"))
        note("Knowledge items/sources/quality", "wks.db item, source, quality, bug_class, item_source")
        note("Zero quality vectors", "quality.dims_state='COMPUTED' with all ten dimensions = 0")

        # --- hunting -------------------------------------------------------
        d["tasks"] = int(scalar(con, "SELECT COUNT(*) FROM task") or 0)
        d["task_states"] = distribution(con, "task", "status")
        d["hypotheses"] = int(scalar(con, "SELECT COUNT(*) FROM hypothesis") or 0)
        d["hyp_states"] = distribution(con, "hypothesis", "status")
        d["hyp_no_differential"] = int(scalar(con,
            "SELECT COUNT(*) FROM hypothesis WHERE differential IS NULL OR TRIM(differential)=''") or 0)
        d["findings"] = int(scalar(con, "SELECT COUNT(*) FROM finding") or 0)
        d["finding_states"] = distribution(con, "finding", "status")
        d["finding_severity"] = distribution(con, "finding", "severity")
        d["finding_confidence"] = round(float(scalar(con, "SELECT AVG(confidence) FROM finding") or 0), 3)
        d["evidence"] = int(scalar(con, "SELECT COUNT(*) FROM evidence") or 0)
        d["evidence_kinds"] = distribution(con, "evidence", "kind")
        d["evidence_hashed"] = int(scalar(con,
            "SELECT COUNT(*) FROM evidence WHERE sha256 IS NOT NULL AND TRIM(sha256)<>''") or 0)
        d["twin_outcomes"] = distribution(con, "evidence", "outcome")
        d["checkpoints"] = int(scalar(con, "SELECT COUNT(*) FROM checkpoint") or 0)
        d["events"] = int(scalar(con, "SELECT COUNT(*) FROM event") or 0)
        d["event_kinds"] = distribution(con, "event", "kind")
        d["recent_events"] = list(con.execute(
            "SELECT kind, source, severity, substr(created_at,1,19) AS at, "
            "substr(COALESCE(payload_json,''),1,90) AS payload "
            "FROM event ORDER BY id DESC LIMIT 12"))
        note("Tasks/hypotheses/findings/evidence", "wks.db task, hypothesis, finding, evidence, checkpoint, event")
        note("Findings approved/rendered", "finding.status, validation_json; portfolio files reported separately")

        # --- coverage map --------------------------------------------------
        d["surface_nodes"] = int(scalar(con, "SELECT COUNT(*) FROM surface_node") or 0)
        d["surface_edges"] = int(scalar(con, "SELECT COUNT(*) FROM surface_edge") or 0)
        d["surface_kinds"] = distribution(con, "surface_node", "kind")
        note("Coverage map", "wks.db surface_node, surface_edge (graph anchors)")

        # --- security ------------------------------------------------------
        d["scope_grants"] = int(scalar(con, "SELECT COUNT(*) FROM scope_grant") or 0)
        d["scope_kinds"] = distribution(con, "scope_grant", "kind")
        d["offensive_grants"] = int(scalar(con,
            "SELECT COUNT(*) FROM scope_grant WHERE offensive_allowed=1") or 0)
        d["hunt_auth"] = int(scalar(con, "SELECT COUNT(*) FROM hunt_authorization") or 0)
        d["fingerprints"] = int(scalar(con, "SELECT COUNT(*) FROM gate_fingerprint") or 0)
        note("Authorization state", "wks.db scope_grant, hunt_authorization, gate_fingerprint")

        # --- skills --------------------------------------------------------
        skill_files = sorted((ROOT / "skills").rglob("SKILL.md"))
        d["skill_files"] = len(skill_files)
        d["skill_dirs"] = Counter(p.relative_to(ROOT / "skills").parts[0] for p in skill_files).most_common()
        d["skill_no_authorize"] = sum(
            1 for p in skill_files
            if re.search(r"^can_authorize:\s*false", p.read_text(encoding="utf-8", errors="replace")[:2000], re.M))
        d["skill_no_execution"] = sum(
            1 for p in skill_files
            if re.search(r"^execution_allowed:\s*false", p.read_text(encoding="utf-8", errors="replace")[:2000], re.M))
        d["skill_ledger"] = int(scalar(con, "SELECT COUNT(*) FROM skill_version_ledger") or 0)
        note("Skills", "filesystem skills/**/SKILL.md and wks.db skill_version_ledger")
    finally:
        con.close()
    return d


def bars(pairs: list[tuple[str, int]], total: int, limit: int = 10) -> str:
    if not pairs:
        return '<div class="muted">no data</div>'
    top = pairs[:limit]
    maximum = max((n for _, n in top), default=1) or 1
    out = []
    for k, n in top:
        pct = 100.0 * n / maximum
        share = f"{100.0 * n / total:.1f}%" if total else "n/a"
        out.append(
            f'<div class="bar-row"><span class="bar-label">{esc(k)}</span>'
            f'<span class="bar-track"><span class="bar-fill" style="width:{pct:.1f}%"></span></span>'
            f'<span class="bar-value">{n} <span class="muted">({share})</span></span></div>')
    return "".join(out)


def table(rows) -> str:
    if not rows:
        return '<div class="muted">no rows</div>'
    rows = [tuple(r) for r in rows]
    head = "".join(f"<th>{esc(i + 1)}</th>" for i in range(len(rows[0])))
    body = "".join("<tr>" + "".join(f"<td>{esc(v)}</td>" for v in r) + "</tr>" for r in rows)
    return f'<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>'


def card(label: str, value, source: str, accent: str = "") -> str:
    cls = f"card {accent}".strip()
    return (f'<div class="{cls}"><div class="card-label">{esc(label)}</div>'
            f'<div class="card-value">{esc(value)}</div>'
            f'<div class="card-source">{esc(source)}</div></div>')


def section(title: str, body: str, subtitle: str = "") -> str:
    sub = f'<div class="sub">{esc(subtitle)}</div>' if subtitle else ""
    anchor = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")
    return f'<section id="{anchor}"><h2>{esc(title)}</h2>{sub}{body}</section>'


def render(d: dict) -> str:
    g = d["gates"]
    score_cls = "good" if g["score_total"] and g["score_total"].startswith("800/800") else ""
    audit_cls = "good" if g["audit_ok"] is True else ("bad" if g["audit_ok"] is False else "")
    cards = "".join([
        card("Coverage score", g["score"], "eval.coverage_score", score_cls),
        card("Self-audit", g["audit"], "orch.cli audit", audit_cls),
        card("Knowledge items", d["items"], "item table"),
        card("Quality vectors", d["quality_rows"], "quality table"),
        card("Classes", d["classes"], "bug_class table"),
        card("SKILL.md files", d["skill_files"], "skills/**/SKILL.md"),
        card("Tasks", d["tasks"], "task table"),
        card("Hypotheses", d["hypotheses"], "hypothesis table"),
        card("Findings", d["findings"], "finding table"),
        card("Evidence rows", d["evidence"], "evidence table"),
        card("Surface nodes", d["surface_nodes"], "surface_node table"),
        card("Surface edges", d["surface_edges"], "surface_edge table"),
    ])
    knowledge = (
        '<div class="cols"><div><h3>Quality validation states</h3>' + bars(d["quality_states"], d["quality_rows"]) +
        '</div><div><h3>Dimension state</h3>' + bars(d["dims_states"], d["quality_rows"]) +
        '</div></div><div class="cols"><div><h3>Class maturity</h3>' + bars(d["class_states"], d["classes"]) +
        '</div><div><h3>Item lifecycle</h3>' + bars(d["item_states"], d["items"]) + '</div></div>'
        f'<p class="kpi">Mean quality score <b>{d["quality_mean"]}</b> · '
        f'computed zero vectors <b>{d["quality_zero_computed"]}</b> · '
        f'active sources <b>{d["sources"]}</b> across <b>{d["hosts"]}</b> hosts · '
        f'items with no source <b>{d["items_no_source"]}</b></p>'
        '<div class="cols"><div><h3>Top classes by items</h3>' + bars(d["top_classes"], d["items"]) +
        '</div><div><h3>Top hosts by sources</h3>' + bars(d["top_hosts"], d["sources"]) + '</div></div>')
    hunting = (
        '<div class="cols"><div><h3>Finding status</h3>' + bars(d["finding_states"], d["findings"]) +
        '</div><div><h3>Finding severity</h3>' + bars(d["finding_severity"], d["findings"]) +
        '</div></div><div class="cols"><div><h3>Hypothesis status</h3>' + bars(d["hyp_states"], d["hypotheses"]) +
        '</div><div><h3>Task status</h3>' + bars(d["task_states"], d["tasks"]) + '</div></div>'
        f'<p class="kpi">Mean finding confidence <b>{d["finding_confidence"]}</b> · '
        f'hypotheses without differential <b>{d["hyp_no_differential"]}</b> · '
        f'evidence with sha256 <b>{d["evidence_hashed"]}</b>/<b>{d["evidence"]}</b> · '
        f'checkpoints <b>{d["checkpoints"]}</b></p>'
        '<h3>Evidence kinds</h3>' + bars(d["evidence_kinds"], d["evidence"]) +
        '<h3>Twin-control outcomes</h3>' + bars(d["twin_outcomes"], d["evidence"]))
    coverage = (
        f'<p class="kpi">nodes <b>{d["surface_nodes"]}</b> · edges <b>{d["surface_edges"]}</b></p>'
        '<h3>Surface node kinds</h3>' + bars(d["surface_kinds"], d["surface_nodes"]))
    activity = (
        '<h3>Event kinds</h3>' + bars(d["event_kinds"], d["events"]) +
        f'<p class="kpi">total events <b>{d["events"]}</b></p>'
        '<h3>Most recent events</h3>' + table(d["recent_events"]))
    security = (
        '<div class="cols"><div><h3>Scope grant kinds</h3>' + bars(d["scope_kinds"], d["scope_grants"]) +
        '</div><div><h3>Fingerprinted gate files</h3>' +
        f'<p class="kpi"><b>{d["fingerprints"]}</b> files recorded</p></div></div>'
        f'<p class="kpi">scope grants <b>{d["scope_grants"]}</b> · offensive allowed <b>{d["offensive_grants"]}</b> · '
        f'hunt authorizations <b>{d["hunt_auth"]}</b></p>')
    skills = (
        f'<p class="kpi">SKILL.md <b>{d["skill_files"]}</b> · '
        f'can_authorize:false <b>{d["skill_no_authorize"]}</b> · '
        f'execution_allowed:false <b>{d["skill_no_execution"]}</b> · '
        f'skill ledger rows <b>{d["skill_ledger"]}</b></p>'
        '<h3>SKILL.md by directory</h3>' + bars(d["skill_dirs"], d["skill_files"]))
    provenance = table([(name, source) for name, source in PROVENANCE]) + (
        f'<p class="kpi">Database <b>{esc(d["db"])}</b> · generated <b>{esc(d["generated"])}</b></p>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hermes Cyber — System Dashboard</title>
<style>
:root{{--bg:#0d1117;--panel:#161b22;--line:#30363d;--fg:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--good:#3fb950;--bad:#f85149;}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,Segoe UI,Roboto,Arial,sans-serif}}
header{{padding:24px 28px;border-bottom:1px solid var(--line);background:linear-gradient(120deg,#161b22,#0d1117)}}
h1{{margin:0;font-size:24px}}h2{{font-size:18px;margin:0 0 12px}}h3{{font-size:14px;margin:16px 0 8px;color:var(--accent)}}
.sub,header p{{color:var(--muted);margin:6px 0 0}}main{{padding:20px 28px;max-width:1400px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fill,minmax(165px,1fr));gap:12px}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:14px}}
.card-value{{font-size:26px;font-weight:700;margin:6px 0;color:var(--fg)}}
.card-label{{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}}
.card-source{{font-size:11px;color:var(--muted)}}.good .card-value{{color:var(--good)}}.bad .card-value{{color:var(--bad)}}
section{{margin-top:26px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:18px}}
.cols{{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:20px}}
.bar-row{{display:flex;align-items:center;gap:8px;margin:5px 0;font-size:13px}}
.bar-label{{width:150px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;color:var(--muted)}}
.bar-track{{flex:1;background:#21262d;border-radius:4px;height:12px;overflow:hidden}}
.bar-fill{{display:block;height:100%;background:var(--accent);opacity:.85}}
.bar-value{{min-width:96px;text-align:right}}table{{width:100%;border-collapse:collapse;font-size:12px}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:600}}td{{overflow-wrap:anywhere}}
.kpi{{color:var(--muted)}}.kpi b{{color:var(--fg)}}.muted{{color:var(--muted)}}
footer{{padding:18px 28px;color:var(--muted);border-top:1px solid var(--line)}}
</style></head><body>
<header><h1>Hermes Cyber — System Dashboard</h1>
<p>Read-only snapshot · generated {esc(d["generated"])} · source {esc(d["db"])}</p>
<p>No network, no credentials, no writes to canonical knowledge or skills.</p></header>
<main>
{section("Health at a glance", '<div class="cards">' + cards + '</div>', "Each card names its source below the value.")}
{section("Knowledge &amp; quality", knowledge, "Missing and computed-zero quality data are shown separately; no invented scores.")}
{section("Hunting pipeline", hunting, "Status values come directly from the canonical tables.")}
{section("Coverage map", coverage, "Nodes and edges linking intents, facts and findings to assets.")}
{section("Activity history", activity, "Event stream from the canonical event table.")}
{section("Security &amp; authorization", security, "Authorization state is displayed, never modified.")}
{section("Skills", skills, "Filesystem count plus the two mandatory frontmatter invariants.")}
{section("Metric provenance", provenance, "Every displayed statistic has a defined source.")}
</main>
<footer>Generated by tools/dashboard.py · stdlib only · read-only SQLite · no external assets</footer>
</body></html>"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=str(ROOT / "reports" / "dashboard.html"))
    ap.add_argument("--skip-gates", action="store_true", help="do not run the two gate commands")
    ap.add_argument("--json", action="store_true", help="also write the raw metric data as JSON")
    args = ap.parse_args()
    data = collect(args.skip_gates)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(render(data), encoding="utf-8", newline="\n")
    if args.json:
        Path(out.with_suffix(".json")).write_text(
            json.dumps(data, default=str, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"DASHBOARD {out}")
    print(f"SCORE {data['gates']['score']} AUDIT {data['gates']['audit']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
