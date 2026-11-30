"""JS analyze (W3 / R9, 'Road to 100'): build model.json from harvest + W2.

Input is a harvest dict from :mod:`orch.js_harvest` plus the ``routes.jsonl``
emitted by W2 (:mod:`orch.surface`). Output is ``model.json`` carrying the four
spec sections — actors, functions, flows, trust boundaries — and the endpoint
literals and routes they were derived from.

A fingerprint of the model's content is stored on every write. Comparing it to
the previous write is what lets the P1 gate tell "model stopped growing" from
"model still growing"; the gate itself lives below. No network, no DB writes:
only the caller-supplied paths are touched.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

# The six fields W2 promised the model layer (orch/surface.py:ROUTE_FIELDS).
ROUTE_FIELDS = ("method", "path", "object", "owner_field",
                "declared_auth", "observed_anonymous_status")

# Only these sections count as model growth. Counts and prose do not.
GROWTH_FIELDS = ("target", "actors", "functions", "flows",
                 "trust_boundaries", "endpoint_literals", "routes")


def read_routes_jsonl(routes_path: str | Path, *, target: str | None = None
                      ) -> list[dict[str, Any]]:
    """Read a W2 routes.jsonl (a file, or a W2 output dir) into route dicts.

    W2 writes ``out_dir/<target>/routes.jsonl``. Missing fields stay null;
    nothing is inferred from a partial route line.
    """
    p = Path(routes_path)
    if p.is_dir():
        p = (p / (target or "default") / "routes.jsonl") if target else \
            (p / "routes.jsonl")
    if not p.is_file():
        return []
    rows: list[dict[str, Any]] = []
    for line in p.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            continue
        for field in ROUTE_FIELDS:
            row.setdefault(field, None)
        rows.append(row)
    return rows


def merge_routes(routes: list[dict[str, Any]], literals: list[str]
                 ) -> list[dict[str, Any]]:
    """Fold harvested endpoint literals into W2 routes without inventing data.

    A literal already covered by a W2 route is not duplicated. A new literal
    becomes a route whose unknown fields are None — the harvest has no method,
    object, auth or observed status for it, so none is claimed.
    """
    out = [dict(r) for r in routes]
    seen = {r.get("path") for r in out}
    for lit in sorted(set(literals or [])):
        if lit in seen:
            continue
        rec: dict[str, Any] = {field: None for field in ROUTE_FIELDS}
        rec["path"] = lit
        out.append(rec)
        seen.add(lit)
    return sorted(out, key=lambda r: (str(r.get("path") or ""),
                                      str(r.get("method") or "")))


def fingerprint(model: dict[str, Any]) -> str:
    """Stable hash of the model's growth-bearing content only."""
    payload = {key: model.get(key) for key in GROWTH_FIELDS}
    blob = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def build_model(harvest: dict[str, Any], routes: list[dict[str, Any]],
                *, previous: dict[str, Any] | None = None
                ) -> dict[str, Any]:
    """Derive model.json content from a harvest and W2 routes."""
    merged = merge_routes(routes, harvest.get("endpoint_literals", []))
    actors = sorted({str(r["declared_auth"]) for r in merged
                     if r.get("declared_auth") is not None})
    model: dict[str, Any] = {
        "target": harvest.get("target"),
        "actors": actors,
        "functions": list(harvest.get("functions", [])),
        "flows": list(harvest.get("source_to_sink", [])),
        "trust_boundaries": [
            {"name": actor, "kind": "declared_auth"} for actor in actors],
        "endpoint_literals": list(harvest.get("endpoint_literals", [])),
        "routes": merged,
    }
    fp = fingerprint(model)
    prev = (previous or {}).get("growth", {}) if previous else {}
    prev_fp = prev.get("fingerprint")
    stable = prev_fp is not None and prev_fp == fp
    model["growth"] = {
        "fingerprint": fp,
        "previous_fingerprint": prev_fp,
        "grown": prev_fp != fp,
        "stable": stable,
        "passes": int(prev.get("passes", 0)) + 1,
    }
    model["counts"] = {
        "actors": len(actors),
        "functions": len(model["functions"]),
        "flows": len(model["flows"]),
        "trust_boundaries": len(model["trust_boundaries"]),
        "endpoint_literals": len(model["endpoint_literals"]),
        "routes": len(merged),
    }
    return model


def emit_model_json(out_path: str | Path, harvest: dict[str, Any], *,
                    routes: list[dict[str, Any]] | None = None,
                    routes_path: str | Path | None = None,
                    target: str | None = None) -> dict[str, Any]:
    """Build and write model.json. Returns the model that was written.

    If ``out_path`` already holds a model, its growth fingerprint is the
    baseline for this pass — that is how "still growing" is detected.
    """
    path = Path(out_path)
    previous: dict[str, Any] | None = None
    if path.is_file():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                previous = loaded
        except (ValueError, OSError):
            previous = None
    if routes is None:
        routes = read_routes_jsonl(routes_path, target=target) \
            if routes_path is not None else []
    model = build_model(harvest, routes, previous=previous)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(model, indent=2, sort_keys=True,
                               default=str) + "\n", encoding="utf-8")
    return model


class ModelStillGrowingError(ValueError):
    """Raised when a consumer tries to act on a model that is not yet stable."""


def _as_model(model_or_path: dict[str, Any] | str | Path) -> dict[str, Any]:
    if isinstance(model_or_path, dict):
        return model_or_path
    return json.loads(Path(model_or_path).read_text(encoding="utf-8"))


def model_ready(model_or_path: dict[str, Any] | str | Path) -> bool:
    """P1 gate: true only after two consecutive passes produced one fingerprint.

    Spec: "the model stops growing. No hypothesis before that." A first pass has
    no baseline, so it is never ready; any change to the growth-bearing content
    on a later pass reopens growth and closes the gate again.
    """
    growth = _as_model(model_or_path).get("growth", {})
    return bool(growth.get("stable")) and not bool(growth.get("grown"))


def refuse_while_growing(model_or_path: dict[str, Any] | str | Path, *,
                         action: str = "hypothesis") -> None:
    """Fail closed: raise before `action` if the P1 model is still growing."""
    if not model_ready(model_or_path):
        raise ModelStillGrowingError(
            "P1 gate: model is still growing; no %s before the model stops "
            "growing (run harvest/analyze again with no new content)" % action)


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("harvest_json", help="harvest JSON produced by js_harvest")
    ap.add_argument("model_json", help="model.json path to write")
    ap.add_argument("--routes", default=None,
                    help="W2 routes.jsonl file or output directory")
    args = ap.parse_args(argv)
    harvest = json.loads(Path(args.harvest_json).read_text(encoding="utf-8"))
    model = emit_model_json(args.model_json, harvest,
                            routes_path=args.routes,
                            target=harvest.get("target"))
    print(json.dumps({"model": str(args.model_json),
                      "growth": model["growth"],
                      "counts": model["counts"]}, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
