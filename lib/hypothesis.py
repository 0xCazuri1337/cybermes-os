"""Hypothesis engine — updated to match REAL v3_wks.db schema.

Real schema:
  hypothesis(hyp_key, hunt_id, statement, class_id, disproof,
             origin, basis, status, confidence, created_at, updated_at, differential)
  origin: surface|knowledge|finding|research|agent
  status: open|testing|validated|invalidated|refuted|unknown_researching

Extended schema for independent verification (P0 #4):
  hypothesis_disproof(hyp_key, attempt_id, disproof_text, evidence_ids, outcome, created_at)
  outcome: pending|refuted|confirmed|inconclusive
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any
from uuid import uuid4

from .utils import utcnow_iso


# ---------------------------------------------------------------------------
# Behaviour signatures for classification
# Maps observed signal sets -> vulnerability class
# ---------------------------------------------------------------------------

SIGNATURES = {
    "sqli": {"sql_error", "mysql_syntax", "postgres_error", "sqlite_error", "union_select", "time_delay"},
    "xss": {"reflected_script", "stored_script", "dom_sink", "event_handler", "svg_onload"},
    "ssrf": {"internal_ip_access", "metadata_endpoint", "cloud_metadata", "loopback_access"},
    "idor": {"sequential_id", "uuid_enumeration", "cross_user_access", "bolа"},
    "authz": {"privilege_escalation", "admin_access", "role_bypass", "horizontal_access"},
    "authn": {"session_fixation", "jwt_none_alg", "password_reset_token", "2fa_bypass"},
    "bizlogic": {"race_condition", "price_manipulation", "workflow_bypass", "coupon_reuse"},
    "deser": {"gadget_chain", "object_injection", "pickle_loads", "yaml_load"},
    "graphql": {"introspection_enabled", "field_suggestion", "batch_query", "alias_overload"},
    "host_header": {"host_header_injection", "cache_poisoning", "password_reset_poisoning"},
    "ssti": {"template_injection", "jinja2_ssti", "twig_ssti", "freemarker_ssti"},
    "path_traversal": {"directory_traversal", "absolute_path", "null_byte", "zip_slip"},
    "file_upload": {"extension_bypass", "mime_bypass", "polyglot", "web_shell"},
    "open_redirect": {"header_location", "javascript_redirect", "meta_refresh"},
    "api_trust": {"mass_assignment", "excessive_data", "broken_object_auth", "broken_function_auth"},
    "cors": {"acao_wildcard", "acao_origin_reflect", "acac_true", "preflight_bypass"},
    "csrf": {"token_missing", "token_predictable", "same_site_none", "referer_check_bypass"},
    "xxe": {"external_entity", "parameter_entity", "blind_xxe", "doc_type_injection"},
    "jwt": {"alg_none", "weak_secret", "key_confusion", "kid_injection"},
    "oauth": {"redirect_uri_bypass", "scope_escalation", "token_replay", "pkce_bypass"},
    "race": {"toctou", "concurrent_request", "double_submit", "balance_race"},
    "cache": {"cache_poisoning", "cache_deception", "header_poisoning", "vary_bypass"},
    "smuggling": {"cl_te", "te_cl", "te_te", "h2_smuggling"},
    "prototype": {"__proto__", "constructor", "prototype_pollution", "gadget"},
    "dom": {"dom_clobbering", "named_access", "form_clobber", "img_clobber"},
    "clickjacking": {"xfo_missing", "csp_frame_ancestors_missing", "iframe_overlay"},
}


def classify_behaviour(signals: list[str]) -> dict[str, Any]:
    """Classify observed signals to a vulnerability class."""
    sig_set = set(signals)
    best = {"classification": "UNKNOWN", "reason": "no signature matches", "support": 0}

    for cls, cls_signals in SIGNATURES.items():
        overlap = sig_set & cls_signals
        if len(overlap) > best["support"]:
            best = {
                "classification": cls,
                "reason": f"matched {len(overlap)} signals: {sorted(overlap)}",
                "support": len(overlap),
            }
    return best


# ---------------------------------------------------------------------------
# HypothesisEngine — generates testable hypotheses
# ---------------------------------------------------------------------------


class HypothesisEngine:
    def __init__(self, con: sqlite3.Connection, hunt_id: str):
        self.con = con
        self.hunt_id = hunt_id
        # Tables already exist in v3_wks.db — no CREATE IF NOT EXISTS
        self._ensure_disproof_table()

    def _ensure_disproof_table(self) -> None:
        """Create hypothesis_disproof table for independent verification tracking."""
        self.con.execute("""
            CREATE TABLE IF NOT EXISTS hypothesis_disproof (
                hyp_key TEXT NOT NULL,
                attempt_id TEXT NOT NULL,
                disproof_text TEXT NOT NULL,
                evidence_ids TEXT NOT NULL DEFAULT '[]',
                outcome TEXT NOT NULL DEFAULT 'pending',
                created_at TEXT NOT NULL,
                PRIMARY KEY (hyp_key, attempt_id),
                FOREIGN KEY (hyp_key) REFERENCES hypothesis(hyp_key) ON DELETE CASCADE
            )
        """)
        self.con.execute("CREATE INDEX IF NOT EXISTS idx_hyp_disproof_hyp ON hypothesis_disproof(hyp_key)")
        self.con.execute("CREATE INDEX IF NOT EXISTS idx_hyp_disproof_outcome ON hypothesis_disproof(outcome)")
        self.con.commit()

    def from_surface(self) -> list[str]:
        """Generate hypotheses from attack surface nodes."""
        # Get endpoints and parameters
        endpoints = self.con.execute(
            "SELECT node_key, name FROM surface_node WHERE hunt_id = ? AND kind = 'endpoint'",
            (self.hunt_id,),
        ).fetchall()
        params = self.con.execute(
            "SELECT node_key, name FROM surface_node WHERE hunt_id = ? AND kind = 'parameter'",
            (self.hunt_id,),
        ).fetchall()

        made = []
        for ep in endpoints:
            for param in params:
                # Test each parameter on each endpoint for major classes
                for cls in ("sqli", "xss", "ssrf", "idor", "authz", "authn"):
                    hyp_key = f"hyp_{self.hunt_id}_{cls}_{uuid4().hex[:8]}"
                    disproof = f"No {cls} behaviour observed when {param['name']} is manipulated on {ep['name']}"
                    basis = json.dumps({"endpoint": ep["name"], "parameter": param["name"]})
                    self.con.execute(
                        """
                        INSERT INTO hypothesis (hyp_key, hunt_id, class_id, statement, disproof, origin, basis, status, confidence, created_at, updated_at)
                        VALUES (?, ?, ?, ?, ?, 'surface', ?, 'open', 0.0, ?, ?)
                        """,
                        (hyp_key, self.hunt_id, cls, f"{cls.upper()} via {param['name']} on {ep['name']}", disproof, basis, utcnow_iso(), utcnow_iso()),
                    )
                    made.append(hyp_key)
        self.con.commit()
        return made

    def from_knowledge(self, class_id: str, limit: int = 3) -> list[str]:
        """Generate hypotheses from knowledge corpus items for a class."""
        rows = self.con.execute(
            """
            SELECT i.id, i.claim, i.body FROM item i
            JOIN item_source isrc ON isrc.item_id = i.id
            JOIN source s ON s.id = isrc.source_id
            WHERE i.class_id = ? AND i.status IN ('VALIDATED', 'ACTIVE')
            ORDER BY s.authority ASC, i.id DESC LIMIT ?
            """,
            (class_id, limit),
        ).fetchall()

        made = []
        for row in rows:
            hyp_key = f"hyp_{self.hunt_id}_{class_id}_{uuid4().hex[:8]}"
            disproof = f"Knowledge claim not reproduced: {row['claim'][:80]}"
            basis = json.dumps({"item_id": row["id"], "claim": row["claim"]})
            self.con.execute(
                """
                INSERT INTO hypothesis (hyp_key, hunt_id, class_id, statement, disproof, origin, basis, status, confidence, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'knowledge', ?, 'open', 0.0, ?, ?)
                """,
                (hyp_key, self.hunt_id, class_id, f"Knowledge-driven: {row['claim']}", disproof, basis, utcnow_iso(), utcnow_iso()),
            )
            made.append(hyp_key)
        self.con.commit()
        return made

    def from_prior_findings(self) -> list[str]:
        """Generate hypotheses from validated findings in this hunt."""
        rows = self.con.execute(
            """
            SELECT f.finding_key, f.class_id, f.title, f.endpoint
            FROM finding f
            JOIN finding_state fs ON fs.finding_key = f.finding_key
            WHERE f.hunt_id = ? AND fs.lifecycle = 'VALIDATED'
            """,
            (self.hunt_id,),
        ).fetchall()

        made = []
        for row in rows:
            hyp_key = f"hyp_{self.hunt_id}_{row['class_id']}_chain_{uuid4().hex[:8]}"
            disproof = f"Chain from {row['finding_key']} does not extend"
            basis = json.dumps({"finding_key": row["finding_key"], "endpoint": row["endpoint"]})
            self.con.execute(
                """
                INSERT INTO hypothesis (hyp_key, hunt_id, class_id, statement, disproof, origin, basis, status, confidence, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'finding', ?, 'open', 0.0, ?, ?)
                """,
                (hyp_key, self.hunt_id, row['class_id'], f"Chain from {row['title']} at {row['endpoint']}", disproof, basis, utcnow_iso(), utcnow_iso()),
            )
            made.append(hyp_key)
        self.con.commit()
        return made

    def open_unknown(self, statement: str, signals: list[str], prefix: str) -> str:
        """§30 dual path: open both classification paths for UNKNOWN behaviour."""
        cls = classify_behaviour(signals)
        hyp_key = f"{prefix}_{cls['classification']}_{uuid4().hex[:8]}"
        disproof = f"Unknown behaviour not classified as {cls['classification']}: {statement}"
        basis = json.dumps({"signals": signals})
        self.con.execute(
            """
            INSERT INTO hypothesis (hyp_key, hunt_id, class_id, statement, disproof, origin, basis, status, confidence, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'research', ?, 'unknown_researching', 0.0, ?, ?)
            """,
            (hyp_key, self.hunt_id, cls['classification'], f"Unknown: {statement}", disproof, basis, utcnow_iso(), utcnow_iso()),
        )
        self.con.commit()
        return hyp_key

    def summary(self) -> dict[str, Any]:
        rows = self.con.execute(
            "SELECT class_id, status, COUNT(*) as c FROM hypothesis WHERE hunt_id = ? GROUP BY class_id, status",
            (self.hunt_id,),
        ).fetchall()
        return {"by_class_status": [dict(r) for r in rows]}

    # --- Independent Verification (P0 #4) ---

    def record_disproof_attempt(
        self,
        hyp_key: str,
        disproof_text: str,
        evidence_ids: list[int],
        outcome: str = "pending",
    ) -> str:
        """Record a disproof attempt for a hypothesis.

        Args:
            hyp_key: The hypothesis key
            disproof_text: The disproof statement being tested
            evidence_ids: List of evidence IDs supporting this attempt
            outcome: 'pending' | 'refuted' | 'confirmed' | 'inconclusive'

        Returns:
            attempt_id
        """
        attempt_id = f"attempt_{uuid4().hex[:12]}"
        self.con.execute(
            """
            INSERT INTO hypothesis_disproof (hyp_key, attempt_id, disproof_text, evidence_ids, outcome, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (hyp_key, attempt_id, disproof_text, json.dumps(evidence_ids), outcome, utcnow_iso()),
        )
        self.con.commit()

        # Update hypothesis status based on outcome
        if outcome == "refuted":
            self.con.execute(
                "UPDATE hypothesis SET status = 'refuted', confidence = 0.0, updated_at = ? WHERE hyp_key = ?",
                (utcnow_iso(), hyp_key),
            )
        elif outcome == "confirmed":
            self.con.execute(
                "UPDATE hypothesis SET status = 'validated', confidence = 1.0, updated_at = ? WHERE hyp_key = ?",
                (utcnow_iso(), hyp_key),
            )
        elif outcome == "inconclusive":
            self.con.execute(
                "UPDATE hypothesis SET status = 'open', confidence = 0.5, updated_at = ? WHERE hyp_key = ?",
                (utcnow_iso(), hyp_key),
            )
        self.con.commit()
        return attempt_id

    def get_disproof_attempts(self, hyp_key: str) -> list[dict[str, Any]]:
        """Get all disproof attempts for a hypothesis."""
        rows = self.con.execute(
            "SELECT * FROM hypothesis_disproof WHERE hyp_key = ? ORDER BY created_at",
            (hyp_key,),
        ).fetchall()
        return [dict(r) for r in rows]

    def has_independent_verification(self, hyp_key: str) -> bool:
        """Check if a hypothesis has been independently verified (multiple attempts with same outcome)."""
        rows = self.con.execute(
            "SELECT outcome, COUNT(*) as c FROM hypothesis_disproof WHERE hyp_key = ? AND outcome IN ('refuted', 'confirmed') GROUP BY outcome HAVING c >= 2",
            (hyp_key,),
        ).fetchall()
        return len(rows) > 0

    def get_unverified_hypotheses(self) -> list[dict[str, Any]]:
        """Get hypotheses that need independent verification."""
        rows = self.con.execute(
            """
            SELECT h.hyp_key, h.class_id, h.statement, h.disproof, h.status, h.confidence,
                   COUNT(d.attempt_id) as attempt_count
            FROM hypothesis h
            LEFT JOIN hypothesis_disproof d ON d.hyp_key = h.hyp_key
            WHERE h.hunt_id = ? AND h.status IN ('testing', 'validated', 'invalidated')
            GROUP BY h.hyp_key
            HAVING attempt_count < 2
            ORDER BY h.confidence DESC, h.created_at
            """,
            (self.hunt_id,),
        ).fetchall()
        return [dict(r) for r in rows]