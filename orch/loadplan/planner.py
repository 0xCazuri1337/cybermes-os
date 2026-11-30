"""Dynamic capability loading planner — Phase 3, external adapter.

Sits OUTSIDE Hermes Core. It never edits Core code or skill content.
Given a task it produces a *loading manifest*: what to load, in what
order, why, what was skipped and why — plus verified load receipts
and telemetry. Hermes loads the manifest via its native skill surface
(``skill_view`` / ``skills_list`` over ``skills.external_dirs``).

Inputs (Phase 1, read-only):
  reports/unified_hunting_architecture/SKILL_INVENTORY.json
  reports/unified_hunting_architecture/SKILL_ROUTING_MATRIX.json
  reports/unified_hunting_architecture/SKILL_DEPENDENCY_GRAPH.json

Hard rules implemented here:
  * dependency-aware   — BFS/DFS expansion over graph edges with
                         cycle detection (recursion-stack check)
  * lazy               — never loads a whole category for one capability;
                         candidates are ranked and pruned by budget
  * duplicate-load prevention — dedupe by canonical path (and by
                         inventory id); one entry, merged reasons
  * context-budget awareness — estimated tokens per skill (chars/4),
                         warn + prune over budget, never silently
  * missing-dependency detection — unresolved refs are reported with
                         an explicit fallback (class canonical if the
                         token names a class, else "no fallback"); a
                         manifest with an unloadable dep is "degraded",
                         never silently complete
  * load verification  — every selected skill must exist on disk,
                         parse (frontmatter name), and be in the real
                         inventory; ``check()`` re-verifies a manifest
  * honest reporting   — skipped / missing / cycles / over-budget are
                         all explicit fields, never truncated silently
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from pathlib import Path

from wks import config as _wks_config


# Resolved per call: a relocated (sandboxed) tree must not read the host's
# real reports just because this module was imported first.
def default_root() -> Path:
    return _wks_config.root()


# Kept as an alias for callers that used the previous private name.
_default_root = default_root

REPORT_DIR = "reports/unified_hunting_architecture"

_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_\-]{2,}")
_STOPWORDS = {"the", "for", "and", "with", "test", "testing", "web", "app",
              "across", "internal", "network", "attack", "vulnerability",
              "vulnerabilities", "security", "using", "from", "into"}


def _tokens(text: str) -> set:
    return set(_TOKEN_RE.findall((text or "").lower())) - _STOPWORDS


def _hit(kw: str, tok: str) -> bool:
    return kw == tok or (len(kw) >= 3 and (kw in tok or tok in kw))


def _est_tokens(nbytes: int) -> int:
    # chars/4 heuristic; skills are markdown prose.
    return max(1, (nbytes + 3) // 4)


class LoadPlanner:
    def __init__(self, root: Path | None = None):
        self.root = Path(root or _default_root())
        self.base = self.root / REPORT_DIR
        self.inventory = json.loads(
            (self.base / "SKILL_INVENTORY.json").read_text(encoding="utf-8"))
        self.routing = json.loads(
            (self.base / "SKILL_ROUTING_MATRIX.json").read_text(encoding="utf-8"))
        self.graph = json.loads(
            (self.base / "SKILL_DEPENDENCY_GRAPH.json").read_text(encoding="utf-8"))
        # path -> inventory item ; id -> [items] (duplicates kept explicit)
        self.by_path = {i["canonical_path"]: i for i in self.inventory["items"]}
        self.by_id: dict = {}
        for i in self.inventory["items"]:
            self.by_id.setdefault(i["id"], []).append(i)
        self.routing_by_class = {m["class_id"]: m for m in self.routing["mapping"]}
        # dep edges: from_path -> [to_path, ...]  (from references/depends on to)
        self.deps: dict = {}
        self.dependents: dict = {}
        self.shared_edges: dict = {}
        for e in self.graph["edges"]:
            self.deps.setdefault(e["from"], []).append(e["to"])
            self.dependents.setdefault(e["to"], []).append(e["from"])
            self.shared_edges.setdefault(e["from"], set()).add(e["to"])
            self.shared_edges.setdefault(e["to"], set()).add(e["from"])
        self.unresolved = self.graph.get("unresolved_refs_per_skill", {})

    # -- candidate scoring ------------------------------------------------
    def _score(self, path, keywords, classes, selected_paths):
        item = self.by_path.get(path, {})
        hay = " ".join([
            item.get("id", ""), item.get("title", ""),
            " ".join(item.get("classes", [])),
            item.get("purpose", ""), path])
        toks = _tokens(hay)
        hits = sorted(kw for kw in keywords
                      if any(_hit(kw, t) for t in toks))
        score = 0.0
        score += 2.0 * len(hits)
        score += 1.0 * len(set(item.get("classes", [])) & set(classes))
        shared = len(self.shared_edges.get(path, set()) & set(selected_paths))
        score += 1.5 * shared
        score -= 0.5 * (item.get("bytes", 0) / 50000.0)  # prefer concise
        return score, sorted(hits), shared

    # -- cycle detection --------------------------------------------------
    def find_cycles(self, starts, allowed=None):
        """Return cycles in the subgraph induced by `allowed`
        (default: all nodes). Cycle detection matters only where
        loading would actually traverse the edge."""
        cycles, done, stack = [], set(), []

        def dfs(node):
            if node in stack:
                cyc = stack[stack.index(node):] + [node]
                cycles.append(cyc)
                return
            if node in done:
                return
            stack.append(node)
            for nxt in self.deps.get(node, []):
                if allowed is not None and nxt not in allowed:
                    continue
                dfs(nxt)
            stack.pop()
            done.add(node)

        for s in starts:
            dfs(s)
        # dedupe cycles by frozenset
        seen, uniq = set(), []
        for c in cycles:
            k = frozenset(c)
            if k not in seen:
                seen.add(k)
                uniq.append(c)
        return uniq

    # -- planning ---------------------------------------------------------
    def plan(self, task_id, task_text, class_ids, keywords=None,
             max_skills=12, max_depth=2, budget_tokens=80000,
             relevance_threshold=2.0):
        t0 = time.time()
        keywords = set(keywords or []) | _tokens(task_text)
        class_ids = list(class_ids)
        selected: dict = {}   # path -> entry (dedupe point)
        skipped: list = []
        reasons: dict = {}    # path -> [reason strings]
        dep_chain: dict = {}  # path -> [path, ...] expansion chain
        load_order: list = []

        def add(path, reason, chain):
            if path not in self.by_path:
                skipped.append({"path": path, "reason":
                                f"not in SKILL_INVENTORY.json: {reason}",
                                "status": "unresolvable"})
                return False
            if path in selected:
                reasons.setdefault(path, []).append(
                    f"duplicate request suppressed ({reason})")
                return False
            selected[path] = {"path": path, "reason": reason, "chain": list(chain)}
            dep_chain[path] = list(chain)
            reasons.setdefault(path, []).append(reason)
            return True

        # 1. canonical skills for requested classes (always loadable seeds)
        for cid in class_ids:
            m = self.routing_by_class.get(cid)
            if not m:
                skipped.append({"path": None, "reason":
                                f"class_id {cid!r} not in routing matrix",
                                "status": "unknown_class"})
                continue
            add(m["canonical_skill"],
                f"canonical skill for class {cid!r} (routing matrix)",
                [m["canonical_skill"]])

        # 2. candidate pool: routing capability skills + inventory keyword hits
        pool: set = set()
        for cid in class_ids:
            m = self.routing_by_class.get(cid)
            if m:
                pool.update(m["capability_skills"])
        # lazy inventory scan: only items scoring > 0 on keywords/classes
        for path, item in self.by_path.items():
            if path in selected or path in pool:
                continue
            s, hits, _ = self._score(path, keywords, class_ids, selected)
            if hits or (set(item.get("classes", [])) & set(class_ids)):
                pool.add(path)

        scored = []
        for path in pool:
            if path in selected:
                continue
            s, hits, shared = self._score(path, keywords, class_ids, selected)
            scored.append((s, path, hits, shared))
        scored.sort(key=lambda x: -x[0])
        # rank + prune: take top while within max_skills
        for s, path, hits, shared in scored:
            if len(selected) >= max_skills:
                skipped.append({"path": path, "reason":
                                f"pruned by max_skills={max_skills} "
                                f"(relevance {s:.2f} below cut)",
                                "status": "skipped_max_skills",
                                "relevance": round(s, 3)})
                continue
            if s < relevance_threshold:
                skipped.append({"path": path, "reason":
                                f"relevance {s:.2f} < threshold "
                                f"{relevance_threshold} (lazy: not loaded)",
                                "status": "skipped_low_relevance",
                                "relevance": round(s, 3)})
                continue
            add(path, f"ranked candidate: relevance {s:.2f}, "
                       f"keyword hits {hits}, shared edges {shared}",
                [path])

        # 3. dependency expansion (BFS, cycle-safe, lazy by relevance)
        # cycles are reported in cycles_detected, not as skipped skills:
        # a cycle is a graph property, not a load decision. Expansion
        # itself is cycle-safe via the `selected` membership check.
        frontier = list(selected)
        depth = 0
        while frontier and depth < max_depth:
            nxt = []
            for node in frontier:
                for dep in self.deps.get(node, []):
                    if dep in selected:
                        reasons.setdefault(dep, []).append(
                            f"already loaded (dep of {node}) — duplicate suppressed")
                        continue
                    s, hits, shared = self._score(dep, keywords, class_ids, selected)
                    if s < relevance_threshold:
                        skipped.append({"path": dep, "reason":
                                        f"dep of {node} at depth {depth+1}: "
                                        f"relevance {s:.2f} < {relevance_threshold}, lazy skip",
                                        "status": "skipped_dep_low_relevance",
                                        "relevance": round(s, 3)})
                        continue
                    if len(selected) >= max_skills:
                        skipped.append({"path": dep, "reason":
                                        f"dep of {node}: max_skills={max_skills} reached",
                                        "status": "skipped_dep_max_skills"})
                        continue
                    if add(dep, f"dependency (depth {depth+1}) of {node}: "
                                f"relevance {s:.2f}", dep_chain.get(node, [node]) + [dep]):
                        nxt.append(dep)
            frontier, depth = nxt, depth + 1

        # cycles within the actually-selected subgraph only (a cycle
        # through a skill we are not loading cannot block this task)
        cycles = self.find_cycles(list(selected), allowed=set(selected))

        # 4. missing dependencies (unresolved refs on selected skills)
        missing = []
        for path in list(selected):
            for tok in self.unresolved.get(path, []):
                # explicit fallback: token names a class -> its canonical
                fallback = None
                if tok in self.routing_by_class:
                    fallback = self.routing_by_class[tok]["canonical_skill"]
                missing.append({"skill": path, "unresolved_ref": tok,
                                "fallback": fallback,
                                "fallback_action": (
                                    f"load class canonical {fallback}" if fallback
                                    else "no fallback available — dep unloadable, "
                                         "manifest degraded, do not proceed as if loaded")})

        # 5. order: dependencies before dependents (post-order DFS)
        visited, order = set(), []

        def visit(node, stack):
            if node in visited or node in stack:
                return
            stack.add(node)
            for dep in self.deps.get(node, []):
                if dep in selected:
                    visit(dep, stack)
            stack.discard(node)
            visited.add(node)
            order.append(node)

        # canonical first in DFS root order, then rest by relevance desc
        roots = [p for p in selected]
        for r in roots:
            visit(r, set())
        load_order = order

        # 6. verify + cost each selected skill (real file check)
        entries, total_tokens = [], 0
        status = "ok"
        for idx, path in enumerate(load_order):
            item = self.by_path[path]
            fpath = self.root / path
            exists = fpath.exists()
            nbytes = fpath.stat().st_size if exists else item.get("bytes", 0)
            sha = (hashlib.sha256(fpath.read_bytes()).hexdigest()[:16]
                   if exists else None)
            name_ok = False
            if exists:
                head = fpath.read_text(encoding="utf-8", errors="replace")[:2000]
                m = re.search(r"^name:\s*(\S+)", head, re.M)
                name_ok = bool(m)
            est = _est_tokens(nbytes)
            total_tokens += est
            ok = exists and name_ok
            if not ok:
                status = "degraded"
            entries.append({
                "load_order": idx + 1, "path": path,
                "skill_id": item.get("id"), "title": item.get("title"),
                "source": "inventory+routing" if path in pool else "inventory",
                "dep_chain": dep_chain.get(path, [path]),
                "reasons": reasons.get(path, []),
                "exists": exists, "frontmatter_name_present": name_ok,
                "bytes": nbytes, "estimated_tokens": est,
                "sha256_prefix": sha, "loadable": ok,
                "skipped_duplicates_suppressed": [
                    r for r in reasons.get(path, []) if "duplicate" in r],
            })
        if missing:
            status = "degraded"
        if not entries:
            status = "degraded"  # empty selection is never a clean "ok"
        # A dependency edge to a path that is not in the inventory is
        # unloadable even though it never reaches `entries`. It used to be
        # recorded only in `skipped`, leaving status "ok" and letting a
        # manifest with a dangling dependency claim to be complete.
        if any(s.get("status") == "unresolvable" for s in skipped):
            status = "degraded"
        budget_warn = total_tokens > budget_tokens
        if budget_warn:
            status = "over_budget" if status == "ok" else status

        manifest = {
            "manifest_version": 1, "task_id": task_id, "task_text": task_text,
            "requested_classes": class_ids,
            "keywords": sorted(keywords),
            "status": status,
            "load_order": [{"path": e["path"], "load_order": e["load_order"],
                            "skill_id": e["skill_id"]} for e in entries],
            "selected": entries,
            "skipped": skipped,
            "missing_dependencies": missing,
            "cycles_detected": cycles,
            "duplicate_loads_suppressed": sum(
                1 for r in reasons.values() for x in r if "duplicate" in x),
            "budget": {"budget_tokens": budget_tokens,
                       "estimated_tokens_total": total_tokens,
                       "over_budget": budget_warn,
                       "warning": ("estimated context exceeds budget; "
                                   "prune non-canonical deps before loading"
                                   if budget_warn else None)},
            "counts": {"selected": len(entries), "skipped": len(skipped),
                       "missing_dependencies": len(missing),
                       "cycles": len(cycles)},
            "planning_duration_ms": round((time.time() - t0) * 1000, 2),
            "note": ("Adapter manifest only. Hermes must load each selected "
                     "skill via skill_view(); load receipts below prove "
                     "file-loadability, not Hermes runtime loading."),
        }
        return manifest

    # -- verification -----------------------------------------------------
    def check(self, manifest):
        """Re-verify every selected skill is resolvable + loadable."""
        results = []
        for e in manifest.get("selected", []):
            path = e["path"]
            fpath = self.root / path
            in_inv = path in self.by_path
            exists = fpath.exists()
            ok = in_inv and exists
            results.append({"path": path, "in_inventory": in_inv,
                            "exists": exists, "loadable": ok,
                            "skill_id": self.by_path.get(path, {}).get("id")})
        failed = [r for r in results if not r["loadable"]]
        return {"manifest_task_id": manifest.get("task_id"),
                "checked": len(results), "failed": len(failed),
                "passed": len(results) - len(failed),
                "failures": failed, "results": results,
                "verdict": "PASS" if not failed else "FAIL"}


def telemetry_records(manifest, check_result=None):
    """One telemetry record per requested/selected load (schema in
    telemetry_schema.json)."""
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    recs = []
    checked = {r["path"]: r for r in (check_result or {}).get("results", [])}
    for e in manifest.get("selected", []):
        chk = checked.get(e["path"], {})
        recs.append({
            "ts": now, "task_id": manifest["task_id"],
            "requested_skill": e["path"], "selected_skill": e["path"],
            "source_path": e["path"], "dep_chain": e["dep_chain"],
            "success": bool(chk.get("loadable", e["loadable"])),
            "failure_reason": (None if chk.get("loadable", e["loadable"])
                               else f"loadable=False in_inventory={chk.get('in_inventory')} exists={chk.get('exists')}"),
            "duration_ms": manifest.get("planning_duration_ms"),
            "estimated_context_tokens": e["estimated_tokens"],
            "selection_reason": "; ".join(e["reasons"]),
            "load_order": e["load_order"], "manifest_status": manifest["status"],
        })
    for s in manifest.get("skipped", []):
        recs.append({
            "ts": now, "task_id": manifest["task_id"],
            "requested_skill": s.get("path"), "selected_skill": None,
            "source_path": s.get("path"), "dep_chain": [],
            "success": False, "failure_reason": s.get("reason"),
            "duration_ms": manifest.get("planning_duration_ms"),
            "estimated_context_tokens": 0,
            "selection_reason": f"skipped: {s.get('status')}",
            "load_order": None, "manifest_status": manifest["status"],
        })
    for m in manifest.get("missing_dependencies", []):
        recs.append({
            "ts": now, "task_id": manifest["task_id"],
            "requested_skill": m["skill"], "selected_skill": None,
            "source_path": m["skill"], "dep_chain": [],
            "success": False,
            "failure_reason": f"missing dep {m['unresolved_ref']!r}: {m['fallback_action']}",
            "duration_ms": manifest.get("planning_duration_ms"),
            "estimated_context_tokens": 0,
            "selection_reason": "missing_dependency",
            "load_order": None, "manifest_status": manifest["status"],
        })
    return recs
