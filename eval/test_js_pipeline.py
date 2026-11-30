"""JS harvest/analyze + P1 model-gate tests (W3 / R9, 'Road to 100').

Proves the W3 obligations to the model layer, using LOCAL FIXTURES ONLY:

1. A synthetic JS bundle yields endpoint literals, sink hits and source-to-sink
   candidates from the fixture text — nothing is fetched and nothing invented.
2. js_analyze builds model.json (actors, functions, flows, trust boundaries,
   endpoint literals) and folds the routes.jsonl emitted by W2 into it.
3. The P1 gate refuses a hypothesis while the model is still growing and only
   admits one once two consecutive harvest/analyze passes agree.

No network calls: socket.socket is patched to raise for the whole run, and the
modules are asserted not to import urllib/requests/http.client. All SQLite work
is in-memory; all files live in a temp sandbox and are removed afterwards.

Run with:  python3 -m eval.test_js_pipeline
"""
from __future__ import annotations

import json
import shutil
import socket
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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


def fresh_con() -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    return con


def fixture_bundle() -> dict:
    """A synthetic local bundle. Every literal/sink/source below is declared here."""
    return {
        "target": "victim.internal",
        "files": [
            {"path": "static/app.js", "source": "\n".join([
                "function loadUser(id) {",
                '  fetch("/api/users/${id}", {method: "GET"});',
                '  document.getElementById("out").innerHTML = location.hash;',
                "}",
            ])},
            {"path": "static/admin.js", "source": "\n".join([
                'const list = "/admin/v1/orders/list";',
                "eval(document.cookie);",
                '$.get("/admin/v1/export");',
            ])},
            {"path": "static/vendor.min.js", "source": "\n".join([
                'var cdn = "https://cdn.example.com/lib.js";',
                "var p = '/health';",
            ])},
        ],
    }


def fixture_w2_routes(out_dir: Path) -> Path:
    """Generate a real W2 routes.jsonl from a synthetic surface observation."""
    from orch import surface
    con = fresh_con()
    obs = [
        {"kind": "host", "name": "victim.internal", "source": "fixture"},
        {"kind": "endpoint", "name": "GET /api/users/{id}", "method": "GET",
         "path": "/api/users/{id}", "object": "user", "owner_field": "id",
         "declared_auth": "user", "observed_anonymous_status": 401,
         "host": "victim.internal", "source": "fixture"},
        {"kind": "endpoint", "name": "GET /api/public/health", "method": "GET",
         "path": "/api/public/health", "declared_auth": "anonymous",
         "observed_anonymous_status": 200,
         "host": "victim.internal", "source": "fixture"},
    ]
    surface.seed_from_observations(con, "w3-h1", obs)
    written = surface.emit_routes_jsonl(
        surface.Surface(con, "w3-h1"), out_dir, target="victim.internal")
    con.close()
    return written["victim.internal"]


def main() -> int:
    from orch import js_harvest

    print("E1 a fixture JS bundle yields endpoint literals from its own text")
    h = js_harvest.harvest_bundle(fixture_bundle())
    literals = h["endpoint_literals"]
    check("template-route endpoint literal harvested",
          "/api/users/${id}" in literals, str(literals))
    check("plain endpoint literals harvested",
          "/admin/v1/orders/list" in literals
          and "/admin/v1/export" in literals, str(literals))
    check("absolute URL is not an endpoint literal",
          "https://cdn.example.com/lib.js" not in literals, str(literals))
    check("short health path literal harvested",
          "/health" in literals, str(literals))
    check("harvest reports per-file provenance",
          h["counts"]["files"] == 3, str(h["counts"]))

    print("\nE2 sink hits and source-to-sink candidates come from fixture text")
    sinks = {(x["file"], x["sink"]) for x in h["sink_hits"]}
    check("innerHTML sink hit recorded",
          ("static/app.js", "innerHTML") in sinks, str(sorted(sinks)))
    check("eval sink hit recorded",
          ("static/admin.js", "eval") in sinks, str(sorted(sinks)))
    sources = {(x["file"], x["source"]) for x in h["source_hits"]}
    check("location.hash source hit recorded",
          ("static/app.js", "location.hash") in sources, str(sorted(sources)))
    check("document.cookie source hit recorded",
          ("static/admin.js", "document.cookie") in sources,
          str(sorted(sources)))
    flows = h["source_to_sink"]
    check("source-to-sink candidate pairs source and sink in one file",
          any(f["file"] == "static/app.js"
              and f["source"] == "location.hash"
              and f["sink"] == "innerHTML" for f in flows), str(flows))
    check("candidate carries the endpoint literal from its own file",
          any(f["file"] == "static/app.js"
              and "/api/users/${id}" in f["endpoints"] for f in flows),
          str(flows))
    check("a file with no source or sink yields no candidate",
          not any(f["file"] == "static/vendor.min.js" for f in flows),
          str(flows))
    check("counts match the emitted collections",
          h["counts"]["sink_hits"] == len(h["sink_hits"])
          and h["counts"]["source_to_sink"] == len(flows),
          str(h["counts"]))

    print("\nE3 analyze builds model.json from the harvest and real W2 routes")
    from orch import js_analyze
    out_dir = Path(tempfile.mkdtemp(prefix="orch-js-pipeline-"))
    try:
        routes_path = fixture_w2_routes(out_dir)
        model_path = out_dir / "model.json"
        model = js_analyze.emit_model_json(model_path, h,
                                           routes_path=routes_path)
        check("model.json written and readable",
              model_path.is_file()
              and json.loads(model_path.read_text(encoding="utf-8")) == model,
              str(model_path))
        check("model carries the four spec sections + literals + routes",
              {"actors", "functions", "flows", "trust_boundaries",
               "endpoint_literals", "routes"} <= set(model),
              str(sorted(model)))
        check("harvested literals land in model.json",
              set(h["endpoint_literals"]) <= set(model["endpoint_literals"]),
              str(model["endpoint_literals"]))
        check("W2 route fields are folded in verbatim",
              any(r.get("path") == "/api/users/{id}"
                  and r.get("object") == "user"
                  and r.get("owner_field") == "id"
                  and r.get("declared_auth") == "user"
                  and r.get("observed_anonymous_status") == 401
                  for r in model["routes"]), str(model["routes"]))
        check("harvested literal becomes a route row, fields not invented",
              any(r.get("path") == "/admin/v1/orders/list"
                  and r.get("method") is None
                  and r.get("observed_anonymous_status") is None
                  for r in model["routes"]), str(model["routes"]))
        check("actors derived from W2 declared_auth values",
              {"user", "anonymous"} <= set(model["actors"]),
              str(model["actors"]))
        check("functions harvested from the fixture bundle",
              any(f["name"] == "loadUser" for f in model["functions"]),
              str(model["functions"]))
        check("flows are the source-to-sink candidates",
              len(model["flows"]) == len(h["source_to_sink"])
              and all({"file", "source", "sink", "endpoints"} <= set(f)
                      for f in model["flows"]), str(model["flows"]))
        check("trust boundaries derived from declared auth, not hardcoded",
              {"user", "anonymous"}
              <= {b["name"] for b in model["trust_boundaries"]},
              str(model["trust_boundaries"]))
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)

    print("\nE4 P1 gate refuses hypotheses while the model is still growing")
    from orch import hypothesis as hyp_mod
    gate_dir = Path(tempfile.mkdtemp(prefix="orch-js-gate-"))
    try:
        routes_path = fixture_w2_routes(gate_dir)
        mp = gate_dir / "model.json"
        js_analyze.emit_model_json(mp, h, routes_path=routes_path)
        growing = json.loads(mp.read_text(encoding="utf-8"))
        check("first pass records a growing model",
              growing["growth"]["grown"] is True
              and growing["growth"]["stable"] is False,
              str(growing["growth"]))
        check("model_ready false while growing",
              js_analyze.model_ready(mp) is False,
              str(growing["growth"]))

        con = fresh_con()
        engine = hyp_mod.HypothesisEngine(con, "w3-gate")

        def guarded_propose():
            js_analyze.refuse_while_growing(mp, action="hypothesis")
            return engine.propose(
                "if the export route is anonymous it exposes order data",
                class_id="idor", disproof="an anonymous request returns 401",
                origin="agent")

        refused = False
        try:
            guarded_propose()
        except js_analyze.ModelStillGrowingError:
            refused = True
        check("P1 gate refuses a hypothesis while the model grows",
              refused, "no ModelStillGrowingError raised")
        check("no hypothesis row created by the refusal",
              con.execute("SELECT COUNT(*) FROM hypothesis").fetchone()[0] == 0,
              "hypothesis row leaked past the gate")

        stable = js_analyze.emit_model_json(mp, h, routes_path=routes_path)
        check("second identical pass makes the model stable",
              stable["growth"]["stable"] is True
              and stable["growth"]["grown"] is False,
              str(stable["growth"]))
        check("model_ready true once the model stopped growing",
              js_analyze.model_ready(mp) is True,
              str(stable["growth"]))
        key = guarded_propose()
        check("hypothesis admitted once the model is stable",
              bool(engine.get(key))
              and con.execute("SELECT COUNT(*) FROM hypothesis").fetchone()[0] == 1,
              str(key))

        grown_bundle = json.loads(json.dumps(h))
        grown_bundle["endpoint_literals"] = sorted(
            grown_bundle["endpoint_literals"] + ["/admin/v1/new"])
        js_analyze.emit_model_json(mp, grown_bundle, routes_path=routes_path)
        check("a new literal restarts model growth",
              js_analyze.model_ready(mp) is False,
              "gate still open after the model changed")
        refused_again = False
        try:
            guarded_propose()
        except js_analyze.ModelStillGrowingError:
            refused_again = True
        check("P1 gate refuses again after growth restarts", refused_again,
              "no ModelStillGrowingError raised on the changed model")
        con.close()
    finally:
        shutil.rmtree(gate_dir, ignore_errors=True)

    print("\nE5 no network traffic and no canonical DB writes")
    for mod in ("orch/js_harvest.py", "orch/js_analyze.py"):
        src = (ROOT / mod).read_text(encoding="utf-8")
        check(f"{mod} imports no network client",
              not any(tok in src for tok in
                      ("urllib", "requests", "http.client", "import socket")),
              "network client token present")
        check(f"{mod} does not reference the canonical DB",
              "wks.db" not in src, "canonical DB path present")

    orig_socket = socket.socket

    def deny_socket(*args, **kwargs):
        raise AssertionError("network call attempted by the JS pipeline")

    net_dir = Path(tempfile.mkdtemp(prefix="orch-js-net-"))
    try:
        socket.socket = deny_socket
        h2 = js_harvest.harvest_bundle(fixture_bundle())
        m2 = js_analyze.emit_model_json(net_dir / "model.json", h2, routes=[])
        check("whole pipeline completes with sockets patched shut",
              m2["counts"]["flows"] > 0 and m2["counts"]["routes"] > 0,
              str(m2["counts"]))
        check("pipeline writes only inside the temp sandbox",
              sorted(p.name for p in net_dir.iterdir()) == ["model.json"],
              str(sorted(p.name for p in net_dir.iterdir())))
    finally:
        socket.socket = orig_socket
        shutil.rmtree(net_dir, ignore_errors=True)

    print()
    if FAILURES:
        print(f"JS PIPELINE: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"JS PIPELINE: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
