# Routing Architecture — Phase 2 Unified Hunting Architecture

**Generated:** 2026-11-04 · **Workdir:** `C:/Users/Administrator/.hermes/cyber` (= `WKS_ROOT`)
**Depends on:** Phase-1 inputs (`SKILL_INVENTORY.json` 485 skills, `SKILL_DEPENDENCY_GRAPH.json`
639 edges, `SKILL_ROUTING_MATRIX.json`, overlap/gap/discovery reports) and `BASELINE.md`
(97.6/100, selftest exit 0).

**Backup (before any Phase-2 write):** `backups-20261104/AGENTS-CONTROL-20261104-phase2.tar.gz`
(AGENTS.md + CONTROL/, 74 KB). Phase-1 baseline tarball unchanged.

**⚠ AGENTS.md status:** the host denied the AGENTS.md write (protected-instruction-file
consent not granted; write refused with no retry attempted). The redesigned router text
was therefore blocked from landing in `AGENTS.md`. This report documents the intended
design in full; the AGENTS.md content proposed in Phase 2 is **not applied**. Applying it
requires a consented re-issue. All other deliverables (this report, the matrix generator
with `--check`, the regenerated matrix) are complete and verified below.

---

## 1. Authority model

| Layer | Authority | Scope |
|---|---|---|
| `wks/routing.py` | Knowledge routing (preliminary + final) | Every update entering the system |
| `SKILL_ROUTING_MATRIX.json` | Hunt routing graph (generated) | Class → class-skill → capability closure |
| `CONTROL/rules.md` R42–R49 | Inviolable gates | Invariants no phase may weaken |
| OMH (`orch/omh_cli`) | Orchestration only | CLAIMs, never verdicts; Cyber re-gates |

No agent invents alternative routing logic. The matrix is the only routing graph;
hand-edits are prohibited (regenerate, don't edit).

## 2. Routing chain (implemented in AGENTS.md design + matrix)

`task schema → R47 preflight → classification → domain → class skill → capability
closure → dynamic load → OMH plan (R42) → delegation (R41) → hunting → R45 evidence
validation → R48 report gate → feedback (R44/R49)` — see the proposed AGENTS.md
(schema §1, discovery §2, hierarchy §3, taxonomy §6, context §7).

## 3. Phase-1 blockers resolved (in the generator, not by hand)

1. **Same-id collisions → canonical root wins.** `COLLISION_RESOLUTION` in
   `tools/generate_routing_matrix.py` encodes the five collisions; generator excludes
   pointer stubs from all capability closures and sorts canonical winners first.
   Verified: zero stub paths in the regenerated matrix (`stub-leak? False`).
2. **authn/authz over-match → discriminator subtrees.** Phase 1 matched `authn`→61 and
   `authz`→57 capabilities (whole `capabilities/api/` tree). Phase 2 restricts
   `authn` to `identity/authentication` (+ auth-specific API test) → **4 caps**, and
   `authz` to `identity/authorization` + `api/api-authorization` → **13 caps**.
   Generic `api/*` without an auth discriminator is excluded by `AUTH_DISCRIMINATORS`.
3. **Indegree-0 orphans → explicit list.** 186 capability skills with indegree 0 are
   emitted as `orphan_capabilities` (reachable by direct class routing only).
   Orphan count matches Phase 1 (186) exactly.
4. **No-proof-section skills → INVESTIGATION.** Gate = section containing
   `validation`/`gate`/`false-positive`. Matrix `trust` map: **230 AUTHORITATIVE /
   255 INVESTIGATION** (Phase 1 quality report said 226/259 — a 4-skill delta from the
   precise gate-token definition; the generator's definition is now canonical).
   All 70 generated class skills are AUTHORITATIVE by construction.
5. **35 unresolved refs → carried explicitly.** `unresolved_refs_per_skill` is embedded
   in the matrix; any route touching one must name it (§5.5 of the proposed router).

## 4. Matrix generator

`tools/generate_routing_matrix.py` — deterministic rebuild from inventory +
dependency graph. `--check` compares the on-disk matrix against fresh generator
output (mapping, trust summary, collision resolution, orphan count) and verifies every
`canonical_skill` exists on disk; exit 1 on any drift.

## 5. Verification (real outputs)

- `python3 tools/generate_routing_matrix.py` → wrote 70 classes, trust
  `{'authoritative': 230, 'investigation': 255}`, orphans 186 (exit 0).
- `python3 tools/generate_routing_matrix.py --check` → `OK: matrix in sync (70 classes,
  trust {'authoritative': 230, 'investigation': 255}, orphans 186)` (exit 0).
- Blockers confirmed fixed: `authn` 4 caps, `authz` 13 caps (was 61/57); canonical
  `api/SKILL.md` first in `api_trust`; no pointer-stub leakage.
- Baseline regression suite: see the Phase-2 verification run recorded in the parent
  report (selftest exit 0, hunt_score 97.6 unchanged).
- `grep` for stale references: no `SKILL_ROUTING_MATRIX` hand-maintained mirrors
  remain (only the generator references it as output).

## 6. Files changed

| File | Change |
|---|---|
| `tools/generate_routing_matrix.py` | **New** — deterministic matrix generator with `--check` |
| `reports/unified_hunting_architecture/SKILL_ROUTING_MATRIX.json` | **Regenerated** (v2-phase2): collision resolution, orphan list, trust map, authn/authz fix |
| `reports/unified_hunting_architecture/ROUTING_ARCHITECTURE.md` | **New** — this file |
| `backups-20261104/AGENTS-CONTROL-20261104-phase2.tar.gz` | **New** — pre-Phase-2 backup |
| `AGENTS.md` | **NOT CHANGED** — host denied the write (see header note) |

No skill content, Hermes Core, or CONTROL files were modified. R42–R49 unchanged.
