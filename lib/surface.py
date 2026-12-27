"""Attack surface graph — updated to match REAL v3_wks.db schema.

Real schema:
  surface_node(node_key, hunt_id, kind, name, attributes JSON, observed 0/1, first_seen, evidence)
  surface_edge(edge_key, hunt_id, src, dst, rel, attributes JSON, first_seen)
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any
from uuid import uuid4

from .utils import utcnow_iso


# Documented kinds (schema comment): host|service|endpoint|identity|boundary|technology|datastore
# 'parameter' is retained because the hypothesis engine generates per-parameter
# hypotheses and the column has no CHECK constraint.
NODE_KINDS = ("host", "service", "endpoint", "identity", "boundary",
              "technology", "datastore", "parameter")

# Documented relations: exposes|authenticates_as|crosses|reads|writes|delegates_to|reachable_from
EDGE_RELATIONS = ("exposes", "authenticates_as", "crosses", "reads", "writes",
                  "delegates_to", "reachable_from")


class Surface:
    def __init__(self, con: sqlite3.Connection, hunt_id: str):
        self.con = con
        self.hunt_id = hunt_id
        # Tables already exist in v3_wks.db — no CREATE IF NOT EXISTS

    def add_node(
        self,
        kind: str,
        name: str,
        *,
        evidence: str | None = None,
        observed: bool = False,
        attributes: dict[str, Any] | None = None,
        evidence_id: int | None = None,   # compat: minted as evidence reference
    ) -> str:
        """Add a surface node. Returns node_key."""
        if kind not in NODE_KINDS:
            raise ValueError(f"unknown node kind {kind!r}; known: {NODE_KINDS}")
        node_key = f"sn_{self.hunt_id}_{kind}_{uuid4().hex[:10]}"
        ev_ref = evidence if evidence is not None else (str(evidence_id) if evidence_id is not None else None)
        self.con.execute(
            """
            INSERT INTO surface_node (node_key, hunt_id, kind, name, attributes, observed, first_seen, evidence)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (node_key, self.hunt_id, kind, name, json.dumps(attributes or {}),
             1 if observed or ev_ref else 0, utcnow_iso(), ev_ref),
        )
        self.con.commit()
        return node_key

    def add_edge(
        self,
        src: str,
        dst: str,
        rel: str,
        *,
        attributes: dict[str, Any] | None = None,
        evidence_id: int | None = None,   # compat only; ignored by real schema
    ) -> str:
        """Add a surface edge. Returns edge_key."""
        if rel not in EDGE_RELATIONS:
            raise ValueError(f"unknown relation {rel!r}; known: {EDGE_RELATIONS}")
        edge_key = f"se_{self.hunt_id}_{uuid4().hex[:12]}"
        self.con.execute(
            """
            INSERT INTO surface_edge (edge_key, hunt_id, src, dst, rel, attributes, first_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (edge_key, self.hunt_id, src, dst, rel, json.dumps(attributes or {}), utcnow_iso()),
        )
        self.con.commit()
        return edge_key

    def nodes(self, kind: str | None = None) -> list[dict[str, Any]]:
        """Get surface nodes, optionally filtered by kind."""
        sql = "SELECT * FROM surface_node WHERE hunt_id = ?"
        args = [self.hunt_id]
        if kind:
            sql += " AND kind = ?"
            args.append(kind)
        sql += " ORDER BY first_seen"
        rows = self.con.execute(sql, args).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["attributes"] = json.loads(d.get("attributes") or "{}")
            # Compat accessors for callers that read evidence_id / metadata:
            d["evidence_id"] = d.get("evidence")
            d["metadata"] = d["attributes"]
            out.append(d)
        return out

    def edges(self) -> list[dict[str, Any]]:
        rows = self.con.execute(
            "SELECT * FROM surface_edge WHERE hunt_id = ? ORDER BY first_seen", (self.hunt_id,)
        ).fetchall()
        return [dict(r) for r in rows]

    def summary(self) -> dict[str, Any]:
        """Summary for completion decision."""
        nodes = self.nodes()
        by_kind: dict[str, int] = {}
        for n in nodes:
            by_kind[n["kind"]] = by_kind.get(n["kind"], 0) + 1
        edges = self.edges()
        return {
            "total_nodes": len(nodes),
            "observed_nodes": len([n for n in nodes if n.get("observed")]),
            "inferred_nodes": len([n for n in nodes if not n.get("observed")]),
            "by_kind": by_kind,
            "total_edges": len(edges),
        }