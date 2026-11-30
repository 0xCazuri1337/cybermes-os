# Phase A implementation plan — campaign-gap hardening (2026-11-27)

## Source and status

- Input of record: `reports/recommendation_roadmap_20261127.md` (R1-R12, phases A/B/C).
- Baseline: `reports/dag-audit-baseline-20261127/`. `python3 -m wks.cli selftest` is green; `python3 -m orch.cli audit` exits 1 with empty output (pre-existing, recorded).
- Status: DRAFT for execution under the user's explicit "go for it and start with plan and delegation" (2026-11-27). No plan acceptance question is outstanding.

## Goal beyond the request

Once Phase A lands, the project can structurally refuse bad campaign work — unaudited offensive dispatch, unattested hunter output, powerless twin tests, and reports without a runnable PoC — before any live campaign runtime exists. The plan aims at that outcome; R1-R4 + R7 are the gate hardening that makes the later campaign build safe.

## Non-goals

- No `campaign.db`, no `engagement.json` fixture data, no live target traffic, no JS harvest runtime (Phase B/C).
- No rewrite of `wks/`; its "research, not intrusion" boundary and `wks/routing.py` sole routing authority stay intact.
- No edits to generated files under `skills/`/`domains/`, to `CONTROL/`, to `db/wks.db`, or to git history. No commit.
- No merge of the two schemas (`wks/schema.sql` and `orch/schema.sql`) — `orch/schema.sql:3-8` mandates separation.

## Assumptions and raw material

- The canonical `db/wks.db` has 79 tables; `evidence` (246 rows) already has `sha256`; `hypothesis` (1,729 rows) already has a mandatory `disproof`; `scope_grant` (268) and `hunt_authorization` (120) exist. These are the substrate, not greenfield.
- The working tree is dirty (30 modified tracked files) with in-progress work. Lanes own only the files listed below and must not touch, revert, stage, or commit any other file.
- All commands run from `C:/Users/Administrator/.hermes/cyber` with `WKS_ROOT=C:/Users/Administrator/.hermes/cyber`.
- Python 3.14, stdlib only. Tests copy the repo into a temp sandbox (pattern in `eval/test_authorization.py:41-47`) rather than writing to the canonical DB.

## Tasks

Each task is a vertical slice. Write scopes are disjoint; no two tasks write the same file. T6 is the closing gate and is run by a different owner than the builders.

### T1 — R1: engagement artifact consistency + hard no-engagement guard (P0)

- Depends on: none.
- Writes: `orch/engagement.py` (new), `eval/test_engagement.py` (new), `orch/agents.py`, `eval/test_authorization.py`.
- Done check: `python3 -m eval.test_engagement` passes, proving (a) an offensive dispatch with no engagement artifact is refused, (b) a disagreement between `engagement.json` kind and `scope.md`/`authorization.txt` is refused, (c) a consistent engagement permits dispatch, (d) READ-only roles are unaffected, and (e) the existing `eval/test_authorization.py` assertions still pass. `python3 -m wks.cli selftest` stays green.

### T2 — R2: hunter brief + skill attestation (P3)

- Depends on: none.
- Writes: `orch/brief.py` (new), `eval/test_brief.py` (new).
- Done check: `python3 -m eval.test_brief` passes, proving a completion is refused when `attestation.txt` is absent or its skill sha256 mismatches the named skill, and accepted when the hash matches. The public API is the real gate function that later callers will invoke; the test exercises real file I/O, not a stub.

### T3 — R3: twin-control outcome vocabulary (P4/P5)

- Depends on: none.
- Writes: `orch/schema.sql`, `orch/finalgate.py`, `eval/test_twin_control.py` (new).
- Done check: `python3 -m eval.test_twin_control` passes, proving two behaviourally identical arms yield `not_applicable` (not `clean`), a differing control yields `proved`, and a report is refused while any row is `needs_follow_up`. The `control_ref` column migration works on BOTH a fresh database and the existing one (see the migration caveat at `orch/schema.sql:199-212`).

### T4 — R4: runnable-PoC gate Q8 + artifact verifier (P6)

- Depends on: none.
- Writes: `orch/reportgate7.py`, `orch/verify_artifacts.py` (new), `eval/test_verify_artifacts.py` (new).
- Done check: `python3 -m eval.test_verify_artifacts` passes, proving the verifier exits 0 only when every finding carries a reproducible command and an evidence reference, and non-zero otherwise. Adding Q8 must not invalidate the 273 stored `report_gate7_answer` rows — version or scope the question accordingly.

### T5 — R7: stale documentation corrections (cross-cutting)

- Depends on: none.
- Writes: root `AGENTS.md`, `wks/schema.sql`.
- Done check: a literal grep finds no claim of generated `domains/` projections and no `wks/http.py` reference (the module is `wks/transport.py`); `python3 -m wks.cli selftest` stays green. Documentation only — no behavior change.

### T6 — closing gate and review (verify role)

- Depends on: T1, T2, T3, T4, T5.
- Writes: `reports/phaseA_gate_20261127.md` only.
- Done check: run `python3 -m wks.cli selftest`, `python3 -m orch.cli audit`, every `eval/test_*.py`, and `git diff --stat`. Report which gates pass, whether the pre-existing `orch.cli audit` exit-1 changed, and whether any lane wrote outside its scope. A non-clean review adds a fix task with its own id and re-runs this gate, at most two rounds.

## Verification strategy

Every done check names an outside judge: a real test command, a gate exit code, or a literal grep. No task is accepted on the builder's own reading of its output. Integration verification runs in T6 after all lane results land.

## Review Focus

Uncovered inputs the requirements imply that no planned test yet covers, likeliest first:

1. **Dirty-tree interference** — 30 modified tracked files could hide a regression. Expected: each lane's diff stays inside its write scope and no other file changes. Owner: T6.
2. **`orch.cli audit` exit 1** — pre-existing failure with empty output. Expected: T6 records whether Phase A changed it rather than assuming. Owner: T6.
3. **Offensive gate vs existing tests** — tightening dispatch could break tests that relied on ungated dispatch. Expected: T1 updates the affected assertions instead of weakening the gate. Owner: T1.
4. **Schema migration on a live DB** — a new `evidence` column must work on the existing 79-table database, not just a fresh one (the schema file documents a prior crash from exactly this). Owner: T3.
5. **Q8 vs stored answers** — a new report-gate question could contradict 273 historical answers. Expected: T4 versions or scopes the question. Owner: T4.

## Sequencing

T1-T5 are disjoint and run in parallel. T6 runs only after all five return. Phase B (R5, R6) and Phase C (R8-R12) are not in this plan and require a fresh acceptance after Phase A's gate.
