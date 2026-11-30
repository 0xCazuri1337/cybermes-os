"""Deterministic 8-layer coverage scorer (Road to 100, plan section 1, E1).

The grade is RE-DERIVED from artifacts on every run. Nothing is keyed to a
fixture name and no result is cached: each layer is a set of named checks over
real files, SQLite tables/columns and gate state in the tree under ``--root``.

Scoring contract (plan section 1): every layer contributes 100 points, split
between checks whose weights are the operational form of the hand rubric.
A check passes only when its artifact predicate is true. The total is the sum
of passing points out of 800; 800/800 is the only score that exits 0.

  python3 -m eval.coverage_score            # current tree; exits 1 at 66%
  python3 -m eval.coverage_score --root X   # any sandbox tree
  python3 -m eval.coverage_score --json     # machine-readable detail
"""
from __future__ import annotations

import argparse
import ast
import importlib.util
import json
import os
import re
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

DEFAULT_ROOT = Path(__file__).resolve().parent.parent
DB_REL = "db/wks.db"

# The complete inspection surface. Tests copy exactly these paths into a
# sandbox; every file check below resolves through this list.
INSPECTED_FILES = (
    "orch/engagement.py",
    "orch/authz.py",
    "routes.jsonl",
    "model.json",
    "orch/js_harvest.py",
    "orch/js_analyze.py",
    "orch/hypothesis.py",
    "orch/campaign.py",
    "orch/policy.py",
    "orch/hunt_exec.py",
    "orch/proof.py",
    "orch/receipts.py",
    "orch/provenance.py",
    "orch/reportgate7.py",
    "orch/verify_artifacts.py",
    "reporting/report-structure.md",
    "orch/reportgen.py",
    "PORTFOLIO.md",
    "PORTFOLIO.json",
    "orch/mutate.py",
    "orch/campaign_next.py",
)


@dataclass(frozen=True)
class Check:
    name: str
    points: int
    fn: Callable[["Inspector"], bool]


@dataclass(frozen=True)
class Layer:
    key: str
    title: str
    checks: tuple[Check, ...]


@dataclass
class LayerResult:
    key: str
    title: str
    points: int
    checks: list[tuple[str, int, bool]]


@dataclass
class ScoreResult:
    layers: list[LayerResult]
    total_points: int
    gate_state: dict[str, object]

    @property
    def total(self) -> float:
        return self.total_points / (100 * len(self.layers))

    def layer(self, key: str) -> LayerResult:
        for layer in self.layers:
            if layer.key == key:
                return layer
        raise KeyError(key)

    def as_dict(self) -> dict[str, object]:
        return {
            "total_points": self.total_points,
            "max_points": 100 * len(self.layers),
            "total": self.total,
            "percent": round(self.total * 100),
            "gate_state": self.gate_state,
            "layers": [
                {
                    "key": layer.key,
                    "title": layer.title,
                    "points": layer.points,
                    "score": layer.points / 100,
                    "checks": [
                        {"name": name, "points": points, "passed": passed}
                        for name, points, passed in layer.checks
                    ],
                }
                for layer in self.layers
            ],
        }


class Inspector:
    """Read-only, cached view of one tree. Missing artifacts read as empty."""

    def __init__(self, root: Path | str) -> None:
        self.root = Path(root)
        self._text: dict[str, str] = {}
        self._exists: dict[str, bool] = {}
        self._counts: dict[str, int] = {}
        self._columns: dict[str, set[str]] = {}
        self._values: dict[tuple[str, str], list[object]] = {}
        self._trees: dict[str, ast.Module | None] = {}
        self._parsed: dict[str, object] = {}
        self._modules: dict[str, object] = {}
        self._loaded: list[str] = []
        self._con: sqlite3.Connection | bool | None = None

    def text(self, rel: str) -> str:
        if rel not in self._text:
            path = self.root / rel
            try:
                self._text[rel] = (path.read_text(encoding="utf-8",
                                                  errors="replace")
                                   if path.is_file() else "")
            except OSError:
                self._text[rel] = ""
        return self._text[rel]

    def exists(self, rel: str) -> bool:
        if rel not in self._exists:
            self._exists[rel] = (self.root / rel).is_file()
        return self._exists[rel]

    def _db(self) -> sqlite3.Connection | bool:
        if self._con is None:
            path = self.root / DB_REL
            if not path.is_file():
                self._con = False
            else:
                try:
                    uri = path.resolve().as_uri() + "?mode=ro"
                    self._con = sqlite3.connect(uri, uri=True)
                except (sqlite3.Error, OSError):
                    self._con = False
        return self._con

    def count(self, table: str) -> int:
        if table not in self._counts:
            con = self._db()
            if con is False:
                self._counts[table] = 0
            else:
                try:
                    row = con.execute(
                        'SELECT count(*) FROM "%s"' % table).fetchone()
                    self._counts[table] = int(row[0]) if row else 0
                except sqlite3.Error:
                    self._counts[table] = 0
        return self._counts[table]

    def columns(self, table: str) -> set[str]:
        if table not in self._columns:
            con = self._db()
            if con is False:
                self._columns[table] = set()
            else:
                try:
                    self._columns[table] = {
                        row[1] for row in con.execute(
                            'PRAGMA table_info("%s")' % table)
                    }
                except sqlite3.Error:
                    self._columns[table] = set()
        return self._columns[table]

    def values(self, table: str, column: str) -> list[object]:
        """Non-aggregate column values: proves rows carry content, not just count."""
        key = (table, column)
        if key not in self._values:
            out: list[object] = []
            con = self._db()
            if isinstance(con, sqlite3.Connection):
                try:
                    out = [row[0] for row in con.execute(
                        'SELECT "%s" FROM "%s"' % (column, table)).fetchall()]
                except sqlite3.Error:
                    out = []
            self._values[key] = out
        return self._values[key]

    def ast_tree(self, rel: str) -> ast.Module | None:
        """Parse source; a token-only stub has no definitions and fails here."""
        if rel not in self._trees:
            try:
                self._trees[rel] = ast.parse(self.text(rel), filename=rel)
            except (SyntaxError, ValueError):
                self._trees[rel] = None
        return self._trees[rel]

    def jsonl(self, rel: str) -> list[dict] | None:
        """Parse a JSONL artifact into records; None means unusable."""
        if rel not in self._parsed:
            rows: list[dict] = []
            try:
                for line in self.text(rel).splitlines():
                    if not line.strip():
                        continue
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        rows = []
                        break
                    rows.append(row)
            except (ValueError, TypeError):
                rows = []
            self._parsed[rel] = rows or None
        parsed = self._parsed[rel]
        return parsed if isinstance(parsed, list) else None

    def json_obj(self, rel: str) -> object | None:
        if rel not in self._parsed:
            try:
                self._parsed[rel] = json.loads(self.text(rel))
            except (ValueError, TypeError):
                self._parsed[rel] = None
        return self._parsed[rel]

    def load_module(self, rel: str) -> object | None:
        """Execute the source FROM THIS TREE as a module (gate behavior).

        Dependencies (``wks``, other ``orch`` modules) resolve through the
        normal import path, so the function under test is the one in the tree
        being graded while its trusted library surface stays stable.
        """
        if rel in self._modules:
            return self._modules[rel]
        path = self.root / rel
        if not rel.endswith(".py") or not path.is_file():
            self._modules[rel] = None
            return None
        stem = Path(rel).stem
        unique = "_evalcov_%s_%x" % (
            stem, abs(hash((str(self.root), rel))) % 100000)
        fullname = f"orch.{unique}" if rel.startswith("orch/") else unique
        try:
            if rel.startswith("orch/"):
                import orch  # noqa: F401 -- parent package for relative imports
            spec = importlib.util.spec_from_file_location(fullname, path)
            if spec is None or spec.loader is None:
                raise ImportError(f"cannot load {rel}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[fullname] = module
            spec.loader.exec_module(module)
            self._modules[rel] = module
            self._loaded.append(fullname)
            return module
        except Exception:
            sys.modules.pop(fullname, None)
            self._modules[rel] = None
            return None

    def close(self) -> None:
        for name in self._loaded:
            sys.modules.pop(name, None)
            if "." in name:
                parent, _, child = name.rpartition(".")
                if hasattr(sys.modules.get(parent), child):
                    delattr(sys.modules[parent], child)
        if isinstance(self._con, sqlite3.Connection):
            self._con.close()


def _ck(name: str, points: int, fn: Callable[[Inspector], bool]) -> Check:
    return Check(name, points, fn)


def _tree(i: "Inspector", rel: str) -> ast.Module | None:
    getter = getattr(i, "ast_tree", None)
    if getter is None:
        try:
            return ast.parse(i.text(rel), filename=rel)
        except (SyntaxError, ValueError):
            return None
    try:
        return getter(rel)
    except Exception:
        return None


def _defines(i: "Inspector", rel: str, *names: str) -> bool:
    tree = _tree(i, rel)
    if tree is None:
        return False
    found = {node.name for node in tree.body
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef,
                                  ast.ClassDef))}
    return all(name in found for name in names)


def _class_defines(i: "Inspector", rel: str, cls: str, *names: str) -> bool:
    tree = _tree(i, rel)
    if tree is None:
        return False
    body = next((node.body for node in tree.body
                 if isinstance(node, ast.ClassDef) and node.name == cls), None)
    if body is None:
        return False
    found = {node.name for node in body
             if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))}
    return all(name in found for name in names)


def _assigns(i: "Inspector", rel: str, *names: str) -> bool:
    tree = _tree(i, rel)
    if tree is None:
        return False
    found: set[str] = set()
    for node in tree.body:
        targets = (node.targets if isinstance(node, ast.Assign)
                   else [node.target] if isinstance(node, ast.AnnAssign) else [])
        found.update(t.id for t in targets if isinstance(t, ast.Name))
    return all(name in found for name in names)


def _module(i: "Inspector", rel: str) -> object | None:
    getter = getattr(i, "load_module", None)
    if getter is None:
        return None
    try:
        return getter(rel)
    except Exception:
        return None


_MISSING = object()


def _call(i: "Inspector", rel: str, name: str, *args: object,
          **kwargs: object) -> object:
    """Return a real function's value, or a sentinel when it cannot run."""
    module = _module(i, rel)
    fn = getattr(module, name, None) if module is not None else None
    if not callable(fn):
        return _MISSING
    try:
        return fn(*args, **kwargs)
    except Exception:
        return _MISSING


def _behavior(i: "Inspector", rel: str, name: str, predicate: Callable,
              *args: object, **kwargs: object) -> bool:
    """Call a REAL function loaded from the inspected tree and check its result."""
    value = _call(i, rel, name, *args, **kwargs)
    if value is _MISSING:
        return False
    try:
        return bool(predicate(value))
    except Exception:
        return False


def _jsonl(i: "Inspector", rel: str) -> list[dict] | None:
    getter = getattr(i, "jsonl", None)
    if getter is not None:
        try:
            return getter(rel) or None
        except Exception:
            return None
    rows: list[dict] = []
    for line in i.text(rel).splitlines():
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except ValueError:
            return None
        if not isinstance(row, dict):
            return None
        rows.append(row)
    return rows or None


def _json_obj(i: "Inspector", rel: str) -> object | None:
    getter = getattr(i, "json_obj", None)
    if getter is not None:
        try:
            return getter(rel)
        except Exception:
            return None
    try:
        return json.loads(i.text(rel))
    except ValueError:
        return None


def _values(i: "Inspector", table: str, column: str) -> list[object]:
    getter = getattr(i, "values", None)
    if getter is None:
        return []
    try:
        return list(getter(table, column) or [])
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Behavioral predicates. Each one keeps the original check name/weight but
# replaces a substring/exists probe with structure + an executed gate function.
# A sandbox of token-only stubs and empty artifacts cannot satisfy them.
# ---------------------------------------------------------------------------
def _p0_engagement(i: "Inspector") -> bool:
    return (_defines(i, "orch/engagement.py", "check", "load", "Engagement")
            and _behavior(
                i, "orch/engagement.py", "check",
                lambda v: (isinstance(v, dict)
                           and v.get("allowed") is False
                           and v.get("engaged") is False),
                None, directory=str(i.root / "__no_engagement__"), target=""))


def _p0_vocab(i: "Inspector") -> bool:
    return (_defines(i, "orch/authz.py", "AuthorizationContext",
                     "detect_prohibited")
            and "NEVER_PERMITTED" in i.text("orch/authz.py")
            and _behavior(i, "orch/authz.py", "detect_prohibited",
                          lambda v: isinstance(v, list) and bool(v),
                          "run sqlmap --dump"))


def _p1_routes(i: "Inspector") -> bool:
    rows = _jsonl(i, "routes.jsonl")
    if not rows:
        return False
    fields = ("method", "path", "object", "declared_auth", "owner_field",
              "observed_anonymous_status")
    if not all(all(key in row for key in fields) for row in rows):
        return False
    if not any(str(row.get("path") or "").startswith("/")
               and str(row.get("method") or "") for row in rows):
        return False
    return _behavior(i, "orch/js_analyze.py", "read_routes_jsonl",
                     lambda v: isinstance(v, list) and len(v) == len(rows),
                     str(i.root / "routes.jsonl"))


def _p1_model(i: "Inspector") -> bool:
    text = i.text("model.json")
    if len(text) < 200:
        return False
    model = _json_obj(i, "model.json")
    if not isinstance(model, dict) or len(model) < 4:
        return False
    counts = model.get("counts")
    if not isinstance(counts, dict) or not counts:
        return False
    if not isinstance(model.get("routes"), list) or not model["routes"]:
        return False
    if not (_defines(i, "orch/js_harvest.py", "harvest_source")
            and _defines(i, "orch/js_analyze.py", "fingerprint",
                         "read_routes_jsonl")):
        return False
    is_fp = lambda v: (isinstance(v, str)
                       and bool(re.fullmatch(r"[0-9a-f]{64}", v)))
    fp1 = _call(i, "orch/js_analyze.py", "fingerprint", model)
    fp2 = _call(i, "orch/js_analyze.py", "fingerprint",
                dict(model, target="scorer-probe"))
    return is_fp(fp1) and is_fp(fp2) and fp1 != fp2


def _p2_origins(i: "Inspector") -> bool:
    return ("disproof" in i.columns("hypothesis")
            and _class_defines(i, "orch/hypothesis.py", "HypothesisEngine",
                               "from_surface", "from_knowledge",
                               "from_prior_findings", "from_error_codes",
                               "from_dual_paths")
            and _behavior(i, "orch/hypothesis.py", "classify_behaviour",
                          lambda v: isinstance(v, dict)
                          and v.get("classification") == "UNKNOWN", []))


def _p2_generators(i: "Inspector") -> bool:
    return (_class_defines(i, "orch/hypothesis.py", "HypothesisEngine",
                           "generate_differentials", "set_differential")
            and _assigns(i, "orch/hypothesis.py", "DIFFERENTIAL_GENERATORS")
            and "differential" in i.text("orch/hypothesis.py"))


def _p3_dispatch(i: "Inspector") -> bool:
    module = _module(i, "orch/authz.py")
    cls = getattr(module, "AuthorizationContext", None) if module else None
    if not callable(cls):
        return False
    try:
        ctx = cls()
        decision = getattr(ctx, "decision", None)
        if not callable(decision):
            return False
        verdict = decision("exploit", asset="victim.internal")
    except Exception:
        return False
    return isinstance(verdict, dict) and verdict.get("allowed") is not True


def _p3_campaign(i: "Inspector") -> bool:
    return (_class_defines(i, "orch/campaign.py", "Campaign", "claim_lease",
                           "coverage", "complete")
            and "attestation" in i.text("orch/campaign.py"))


def _p4_evidence(i: "Inspector") -> bool:
    return (i.count("evidence") > 0
            and "sha256" in i.columns("evidence")
            and any(bool(re.fullmatch(r"[0-9a-fA-F]{64}", str(v or "")))
                    for v in _values(i, "evidence", "sha256")))


def _p4_adhoc(i: "Inspector") -> bool:
    return (_defines(i, "orch/policy.py", "safe_proof")
            and _class_defines(i, "orch/hunt_exec.py", "ActiveHuntExecutor",
                               "probe_differential"))


def _p4_tiers(i: "Inspector") -> bool:
    return (_defines(i, "orch/proof.py", "cap_verdict", "evaluate")
            and _defines(i, "orch/receipts.py", "claim_hash", "effective_port")
            and _class_defines(i, "orch/receipts.py", "ReceiptLedger",
                               "fence", "validate")
            and _behavior(i, "orch/proof.py", "cap_verdict",
                          lambda v: v != "poc_verified",
                          "exact_replay", "poc_verified"))


def _p5_provenance(i: "Inspector") -> bool:
    return (_defines(i, "orch/provenance.py", "is_valid_provenance",
                     "set_provenance", "corrections")
            and _behavior(i, "orch/provenance.py", "is_valid_provenance",
                          lambda v: v is False, "NOT_A_REAL_PROVENANCE"))


def _p6_report_gate(i: "Inspector") -> bool:
    return (i.count("report_gate7_answer") > 0
            and _defines(i, "orch/reportgate7.py", "evaluate", "record", "check")
            and _behavior(i, "orch/reportgate7.py", "evaluate",
                          lambda v: isinstance(v, dict)
                          and v.get("passed") is False, {}, 2))


def _p6_verifier(i: "Inspector") -> bool:
    stub = {"findings": [{"finding_key": "F4", "reproducible_command": "x",
                          "evidence_ref": "y"}]}
    return (_defines(i, "orch/verify_artifacts.py", "verify_report", "main")
            and _behavior(i, "orch/verify_artifacts.py", "verify_report",
                          lambda v: isinstance(v, dict) and v.get("ok") is False,
                          stub))


def _p6_structure(i: "Inspector") -> bool:
    text = i.text("reporting/report-structure.md")
    return i.exists("reporting/report-structure.md") and len(text) > 500 and "# " in text


def _p6_renderer(i: "Inspector") -> bool:
    doc = _json_obj(i, "PORTFOLIO.json")
    if not (isinstance(doc, dict) and isinstance(doc.get("findings"), list)
            and isinstance(doc.get("coverage"), dict)
            and isinstance(doc.get("label"), str) and doc["label"]):
        return False
    if len(i.text("PORTFOLIO.md")) < 50:
        return False
    return (_defines(i, "orch/reportgen.py", "verification_status",
                     "render_json", "emit", "is_approved")
            and _behavior(i, "orch/reportgen.py", "is_approved",
                          lambda v: v is True, {"approved": True})
            and _behavior(i, "orch/reportgen.py", "is_approved",
                          lambda v: v is False, {}))


def _loop_mutate(i: "Inspector") -> bool:
    if not _defines(i, "orch/mutate.py", "is_proven", "derive_followups",
                    "mutate"):
        return False
    proof = {"ok": True, "verdict": "poc_verified", "primitive": "unauth",
             "target": "victim.internal"}
    made = _behavior(
        i, "orch/mutate.py", "derive_followups",
        lambda v: (isinstance(v, list) and bool(v)
                   and all(isinstance(x, dict)
                           and x.get("kind") == "follow_up" for x in v)), proof)
    empty = _behavior(i, "orch/mutate.py", "derive_followups",
                      lambda v: v == [], {})
    return made and empty


def _loop_tick(i: "Inspector") -> bool:
    return (_defines(i, "orch/campaign_next.py", "tick")
            and _class_defines(i, "orch/campaign.py", "Campaign",
                               "enqueue_followup", "events")
            and "mutate" in i.text("orch/campaign.py"))


# Weights are the operational form of the rubric's "Now" grades: they sum to
# 100 per layer and reproduce the plan's 5.25/8 on the current tree.
LAYERS: tuple[Layer, ...] = (
    Layer("P0", "P0 authorization", (
        _ck("engagement file gate", 35, _p0_engagement),
        _ck("closed authorization vocabulary", 25, _p0_vocab),
        _ck("hunt_authorization rows", 20,
            lambda i: i.count("hunt_authorization") > 0),
        _ck("scope_grant rows", 20,
            lambda i: i.count("scope_grant") > 0),
    )),
    Layer("P1", "P1 model", (
        _ck("surface_node rows", 25,
            lambda i: i.count("surface_node") > 0),
        _ck("surface_edge rows", 25,
            lambda i: i.count("surface_edge") > 0),
        _ck("routes.jsonl model fields", 25, _p1_routes),
        _ck("model.json + JS harvest/analyze", 25, _p1_model),
    )),
    Layer("P2", "P2 hypotheses", (
        _ck("hypothesis rows", 25,
            lambda i: i.count("hypothesis") > 0),
        _ck("disproof + five origins", 25, _p2_origins),
        _ck("written differential column", 25,
            lambda i: "differential" in i.columns("hypothesis")),
        _ck("five generators + required differential", 25, _p2_generators),
    )),
    Layer("P3", "P3 dispatch", (
        _ck("task + agent_run ledger", 25, lambda i: (
            i.count("task") > 0 and i.count("agent_run") > 0)),
        _ck("checkpoint + task_dep queue", 25, lambda i: (
            i.count("checkpoint") > 0 and i.count("task_dep") > 0)),
        _ck("authorization gate on dispatch", 25, _p3_dispatch),
        _ck("claim-lease + coverage + attestation", 25, _p3_campaign),
    )),
    Layer("P4", "P4 proof/controls", (
        _ck("evidence with sha256", 30, _p4_evidence),
        _ck("tool_attempt ledger", 25,
            lambda i: i.count("tool_attempt") > 0),
        _ck("ad-hoc differential proof", 30, _p4_adhoc),
        _ck("two-tier proof + receipts + independent verifier", 15, _p4_tiers),
    )),
    Layer("P5", "P5 ledger", (
        _ck("finding_transition ledger", 35,
            lambda i: i.count("finding_transition") > 0),
        _ck("revalidation_queue + gate state", 30, lambda i: (
            i.count("revalidation_queue") > 0
            and i.count("gate_fingerprint") > 0)),
        _ck("provenance_correction guard", 35, _p5_provenance),
    )),
    Layer("P6", "P6 report", (
        _ck("report gate + stored answers", 45, _p6_report_gate),
        _ck("deterministic artifact verifier", 25, _p6_verifier),
        _ck("report structure document", 20, _p6_structure),
        _ck("renderer + asserted/verified labels + PORTFOLIO", 10,
            _p6_renderer),
    )),
    Layer("LOOP", "Recursive loop", (
        _ck("mutate enqueues follow-up", 50, _loop_mutate),
        _ck("campaign tick consumes mutation", 50, _loop_tick),
    )),
)


for _layer in LAYERS:
    if sum(check.points for check in _layer.checks) != 100:
        raise AssertionError("layer %s weights must sum to 100" % _layer.key)


def score(root: Path | str) -> ScoreResult:
    """Inspect ``root`` and return a fresh, fully derived ScoreResult."""
    inspector = Inspector(root)
    try:
        results: list[LayerResult] = []
        for layer in LAYERS:
            detail: list[tuple[str, int, bool]] = []
            earned = 0
            for check in layer.checks:
                passed = bool(check.fn(inspector))
                if passed:
                    earned += check.points
                detail.append((check.name, check.points, passed))
            results.append(LayerResult(layer.key, layer.title, earned, detail))
        gate_state: dict[str, object] = {
            "gate_fingerprint_rows": inspector.count("gate_fingerprint"),
            "db_present": inspector._db() is not False,
        }
        return ScoreResult(results, sum(layer.points for layer in results),
                           gate_state)
    finally:
        inspector.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root",
                        default=os.environ.get("WKS_ROOT", str(DEFAULT_ROOT)),
                        help="tree to inspect (default: WKS_ROOT or project root)")
    parser.add_argument("--json", action="store_true",
                        help="emit machine-readable per-layer detail")
    args = parser.parse_args(argv)

    result = score(args.root)
    if args.json:
        print(json.dumps(result.as_dict(), indent=2))
    else:
        print("COVERAGE SCORE  root: %s" % args.root)
        for layer in result.layers:
            print("  %-34s %.2f  (%d/100)" % (
                layer.title, layer.points / 100, layer.points))
            for name, points, passed in layer.checks:
                print("    [%s] %s (%d)" % (
                    "PASS" if passed else "FAIL", name, points))
        print("GATE STATE  gate_fingerprint rows=%s  db_present=%s" % (
            result.gate_state["gate_fingerprint_rows"],
            result.gate_state["db_present"]))
        print("TOTAL %d/%d = %.5f (%d%%)" % (
            result.total_points, 100 * len(result.layers), result.total,
            round(result.total * 100)))
    return 0 if result.total_points == 100 * len(result.layers) else 1


if __name__ == "__main__":
    raise SystemExit(main())
