"""Surface-model tests (W2 / R6, 'Road to 100').

Proves the two things W2 owes the model layer:

1. Real relationships are emitted into ``surface_edge`` from fixture surface
   observations — derived from the fixture, never invented. A relationship to
   a node the fixture did not declare is NOT emitted.
2. A per-target ``routes.jsonl`` artifact carries method, path, object, owner
   field, declared auth and observed-anonymous-status, each copied from the
   fixture. Missing fixture fields stay null rather than being guessed.

Runs against an in-memory SQLite DB and a temp output dir: no live traffic and
no write to the canonical db/wks.db.

Run with:  python3 -m eval.test_surface_model
"""
from __future__ import annotations

import json
import sqlite3
import sys
import tempfile
import shutil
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


def fixture_observations() -> list[dict]:
    """A synthetic surface. Every field below is fixture-declared ground truth."""
    return [
        {"kind": "host", "name": "victim.internal", "source": "fixture"},
        {"kind": "service", "name": "https", "host": "victim.internal",
         "port": 443, "source": "fixture"},
        {"kind": "identity", "name": "anonymous", "source": "fixture"},
        {"kind": "identity", "name": "user", "source": "fixture"},
        {"kind": "boundary", "name": "app-db", "source": "fixture"},
        {"kind": "datastore", "name": "users-db", "source": "fixture"},
        {"kind": "endpoint", "name": "GET /api/users/{id}",
         "method": "GET", "path": "/api/users/{id}",
         "object": "user", "owner_field": "id", "declared_auth": "user",
         "observed_anonymous_status": 401,
         "host": "victim.internal", "service": "https",
         "reads": "users-db", "boundary": "app-db", "source": "fixture"},
        {"kind": "endpoint", "name": "GET /api/public/health",
         "method": "GET", "path": "/api/public/health",
         "declared_auth": "anonymous", "observed_anonymous_status": 200,
         "host": "victim.internal", "service": "https", "source": "fixture"},
        {"kind": "endpoint", "name": "POST /api/users",
         "method": "POST", "path": "/api/users",
         "object": "user", "declared_auth": "user",
         "host": "victim.internal", "service": "https", "source": "fixture"},
    ]


def main() -> int:
    from orch import surface

    out_dir = Path(tempfile.mkdtemp(prefix="orch-surface-model-"))
    try:
        # ---------------------------------------------------------------- E1
        print("E1 seeding a fixture emits real edges into surface_edge")
        con = fresh_con()
        obs = fixture_observations()
        s = surface.Surface(con, "h1")
        s.seed_from_observations("h1", obs) if hasattr(s, "seed_from_observations") \
            else surface.seed_from_observations(con, "h1", obs)

        emitted = surface.emit_edges(con, "h1", obs)
        edges = surface.Surface(con, "h1").edges()
        rels = {(e["src"], e["rel"], e["dst"]) for e in edges}

        check("surface_edge has rows after fixture seed (>0)", len(edges) > 0,
              f"edges={len(edges)}")
        check("emit_edges reports the emitted count", emitted == len(edges),
              f"emitted={emitted}, rows={len(edges)}")
        host_key = surface._key("host", "victim.internal", "h1")
        svc_key = surface._key("service", "https", "h1")
        check("host exposes service edge is derived",
              (host_key, "exposes", svc_key) in rels, str(sorted(rels))[:300])
        pub_key = surface._key("endpoint", "GET /api/public/health", "h1")
        check("service exposes endpoint edge is derived",
              (svc_key, "exposes", pub_key) in rels, str(sorted(rels))[:300])
        anon_key = surface._key("identity", "anonymous", "h1")
        check("declared auth yields authenticates_as edge",
              (pub_key, "authenticates_as", anon_key) in rels,
              str(sorted(rels))[:300])
        users_key = surface._key("endpoint", "GET /api/users/{id}", "h1")
        db_key = surface._key("datastore", "users-db", "h1")
        check("reads edge is derived from fixture",
              (users_key, "reads", db_key) in rels, str(sorted(rels))[:300])
        bnd_key = surface._key("boundary", "app-db", "h1")
        check("crosses edge is derived from fixture",
              (users_key, "crosses", bnd_key) in rels, str(sorted(rels))[:300])

        # ---------------------------------------------------------------- E2
        print("\nE2 edges are derived, never invented")
        con2 = fresh_con()
        # A declared_auth with no matching identity node must NOT create one.
        ghost = [{"kind": "endpoint", "name": "GET /ghost",
                  "method": "GET", "path": "/ghost",
                  "declared_auth": "no-such-identity",
                  "service": "https", "host": "victim.internal",
                  "source": "fixture"}]
        all_obs = obs + ghost
        surface.seed_from_observations(con2, "h2", all_obs)
        surface.emit_edges(con2, "h2", all_obs)
        ghost_key = surface._key("endpoint", "GET /ghost", "h2")
        ghost_edges = surface.Surface(con2, "h2").edges(node=ghost_key)
        check("no edge invented for an undeclared identity",
              not any(e["rel"] == "authenticates_as" for e in ghost_edges),
              str([dict(e) for e in ghost_edges]))
        check("declared host/service edges still derived for that node",
              any(e["rel"] == "exposes" for e in ghost_edges),
              str([dict(e) for e in ghost_edges]))
        before = len(surface.Surface(con2, "h2").edges())
        surface.emit_edges(con2, "h2", all_obs)  # idempotent replay
        after = len(surface.Surface(con2, "h2").edges())
        check("re-emitting the fixture is idempotent", before == after and before > 0,
              f"before={before}, after={after}")

        # ---------------------------------------------------------------- E3
        print("\nE3 routes.jsonl carries fixture-derived fields, per target")
        con3 = fresh_con()
        surface.seed_from_observations(con3, "h3", obs)
        s3 = surface.Surface(con3, "h3")
        paths = surface.emit_routes_jsonl(s3, out_dir)
        target_file = out_dir / "victim.internal" / "routes.jsonl"
        check("routes.jsonl written for the fixture target",
              target_file.exists() and "victim.internal" in paths,
              str(paths))
        rows = []
        if target_file.exists():
            rows = [json.loads(line) for line in
                    target_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()]
        check("one route line per fixture endpoint", len(rows) == 3,
              f"rows={len(rows)}")
        by_path = {r.get("path"): r for r in rows}
        required = {"method", "path", "object", "owner_field",
                    "declared_auth", "observed_anonymous_status"}
        check("every route line carries all six model fields",
              all(required <= set(r) for r in rows),
              str([sorted(r) for r in rows]))
        users = by_path.get("/api/users/{id}", {})
        check("object/owner/auth/status copied from fixture",
              users.get("object") == "user"
              and users.get("owner_field") == "id"
              and users.get("declared_auth") == "user"
              and users.get("observed_anonymous_status") == 401,
              str(users))
        health = by_path.get("/api/public/health", {})
        check("missing object/owner stay null, not invented",
              health.get("object") is None and health.get("owner_field") is None,
              str(health))
        create = by_path.get("/api/users", {})
        check("unobserved anonymous status stays null",
              create.get("observed_anonymous_status") is None,
              str(create))

        # ---------------------------------------------------------------- E4
        print("\nE4 existing surface behavior stays intact")
        rep = s3.reachability_facts()
        check("reachability_facts still reports endpoints",
              rep.get("endpoints") == 3, str(rep)[:200])
        check("unauthenticated-endpoint view still works",
              isinstance(rep.get("unauthenticated_endpoints"), list), str(rep)[:200])
        check("view() still derives a representation",
              s3.view().get("representation") in
              {"endpoint_graph", "identity_map", "service_map", "asset_graph",
               "attack_graph"}, str(s3.view())[:200])

        con.close(); con2.close(); con3.close()
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)

    print()
    if FAILURES:
        print(f"SURFACE MODEL: {PASSES} passed, {len(FAILURES)} FAILED")
        for f in FAILURES:
            print(f"  - {f}")
        return 1
    print(f"SURFACE MODEL: ALL {PASSES} CHECKS PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
