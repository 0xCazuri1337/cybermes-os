"""Hunt readiness scorer.

Measures how ready the harness is to hunt a class, across dimensions:

  PROOF      — confirmed findings per class (target >= 6)
  VARIANT    — distinct variants tested per class (target >= 6)
  COVERAGE   — in-scope hosts observed vs total discovered (target >= 0.8)
  MARGIN     — buffer between confirmed findings and FP downgrades (target >= 0.5)

Outputs a 0-100 score with per-dimension breakdown and a list of weakest
dimensions so the next hunt knows which class to prioritize.

Run from the project root:

    WKS_ROOT=C:/Users/Administrator/.hermes/cyber-v3 \
    PYTHONPATH=C:/Users/Administrator/.hermes/cyber-v3/wks \
    python3 tools/hunt_score.py
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Optional

WKS_ROOT = os.environ.get("WKS_ROOT", "C:/Users/Administrator/.hermes/cyber-v3")
DB_PATH = Path(WKS_ROOT) / "db" / "v3_wks.db"

# Dimension weights (sum to 1.0). PROOF and VARIANT dominate because a hunt
# that can't confirm or vary its tests is not producing reportable findings.
WEIGHTS = {
    "proof": 0.35,
    "variant": 0.25,
    "coverage": 0.25,
    "margin": 0.15,
}

# Targets per dimension (what "good" looks like).
TARGETS = {
    "proof": 6,          # confirmed findings per class
    "variant": 6,        # distinct variants tested per class
    "coverage": 0.80,    # in-scope hosts / discovered hosts
    "margin": 0.50,      # confirmed / (confirmed + FP downgraded)
}


def _connect() -> Optional[sqlite3.Connection]:
    if not DB_PATH.exists():
        return None
    con = sqlite3.connect(str(DB_PATH))
    con.row_factory = sqlite3.Row
    return con


def _table_exists(con: sqlite3.Connection, name: str) -> bool:
    row = con.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,)
    ).fetchone()
    return row is not None


def _score_dimension(value: float, target: float) -> float:
    """0-1 score: value/target capped at 1.0."""
    if target == 0:
        return 1.0 if value > 0 else 0.0
    return min(1.0, value / target)


def score() -> dict:
    """Compute the hunt readiness score. Returns a dict with overall +
    per-dimension breakdown."""
    result = {
        "overall": 0.0,
        "dimensions": {},
        "weakest": [],
        "tables_available": [],
    }

    con = _connect()
    if con is None:
        result["error"] = f"no WKS database at {DB_PATH}"
        return result

    try:
        available = []
        for t in ("hunt_record", "variant_ledger", "evidence_capture", "bug_class"):
            if _table_exists(con, t):
                available.append(t)
        result["tables_available"] = available

        # --- PROOF: confirmed findings per class ---
        proof_values: dict[str, int] = {}
        if _table_exists(con, "hunt_record"):
            rows = con.execute(
                "SELECT class_id, confirmed_findings FROM hunt_record WHERE status='completed'"
            ).fetchall()
            for r in rows:
                cid = r["class_id"]
                proof_values[cid] = proof_values.get(cid, 0) + int(r["confirmed_findings"] or 0)

        # --- VARIANT: distinct variants tested per class ---
        variant_values: dict[str, int] = {}
        if _table_exists(con, "variant_ledger"):
            rows = con.execute(
                "SELECT class_id, COUNT(DISTINCT variant) n FROM variant_ledger GROUP BY class_id"
            ).fetchall()
            for r in rows:
                variant_values[r["class_id"]] = int(r["n"] or 0)

        # --- COVERAGE: in-scope hosts / discovered hosts ---
        coverage_values: dict[str, float] = {}
        if _table_exists(con, "hunt_record"):
            rows = con.execute(
                "SELECT class_id, scope_ok FROM hunt_record WHERE status='completed'"
            ).fetchall()
            for r in rows:
                cid = r["class_id"]
                coverage_values[cid] = coverage_values.get(cid, 0.0) + (1.0 if r["scope_ok"] else 0.0)
            # Normalize: fraction of completed hunts that passed scope
            total_per_class: dict[str, int] = {}
            rows2 = con.execute(
                "SELECT class_id, COUNT(*) n FROM hunt_record WHERE status='completed' GROUP BY class_id"
            ).fetchall()
            for r in rows2:
                total_per_class[r["class_id"]] = int(r["n"] or 0)
            for cid in coverage_values:
                coverage_values[cid] /= total_per_class.get(cid, 1)

        # --- MARGIN: confirmed / (confirmed + FP downgraded) ---
        margin_values: dict[str, float] = {}
        if _table_exists(con, "hunt_record"):
            rows = con.execute(
                "SELECT class_id, confirmed_findings, fp_downgraded FROM hunt_record WHERE status='completed'"
            ).fetchall()
            for r in rows:
                cid = r["class_id"]
                conf = int(r["confirmed_findings"] or 0)
                fp = int(r["fp_downgraded"] or 0)
                denom = conf + fp
                margin_values[cid] = (conf / denom) if denom > 0 else 0.0

        # Aggregate across all classes seen
        all_classes = set(proof_values) | set(variant_values) | set(coverage_values) | set(margin_values)

        dims: dict[str, dict] = {}
        overall_parts: list[float] = []

        for dim, target in TARGETS.items():
            values = {
                "proof": proof_values,
                "variant": variant_values,
                "coverage": coverage_values,
                "margin": margin_values,
            }[dim]

            if not values:
                dims[dim] = {"score": 0.0, "value": 0.0, "target": target, "classes": {}}
                overall_parts.append(0.0)
                continue

            class_scores = {}
            for cid in all_classes:
                v = values.get(cid, 0.0)
                class_scores[cid] = {
                    "value": round(v, 3),
                    "score": round(_score_dimension(v, target), 3),
                }
            dim_score = sum(cs["score"] for cs in class_scores.values()) / len(class_scores)
            dims[dim] = {
                "score": round(dim_score, 3),
                "target": target,
                "classes": class_scores,
            }
            overall_parts.append(dim_score * WEIGHTS[dim])

        result["dimensions"] = dims
        result["overall"] = round(sum(overall_parts) * 100, 1)

        # Weakest dimensions first
        sorted_dims = sorted(dims.items(), key=lambda kv: kv[1]["score"])
        result["weakest"] = [d for d, _ in sorted_dims]

    finally:
        con.close()

    return result


def main() -> int:
    out = score()
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())