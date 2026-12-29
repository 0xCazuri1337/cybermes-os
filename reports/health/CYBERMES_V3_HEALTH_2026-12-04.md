# CyberMes V3 — Health & Score

**Date:** 2026-12-04 (Africa/Cairo)  
**Scope:** `C:\Users\Administrator\.hermes\cyber-v3` — read-only audit  
**Canonical DB:** `db/v3_wks.db` (25.3 MB)  
**Verdict:** **55/100 — CAUTION. Foundation sound; execution pipeline not production-ready.**

---

## 1. Score

| Area | Weight | Earned | Basis |
|---|---:|---:|---|
| Build & tests | 20 | **20** | 137 passed, 14 subtests, 9.01 s; `compileall` clean; all modules import |
| DB integrity | 15 | **13** | `integrity_check` ok, `foreign_key_check` empty, 96 tables; 2 audit rows, 1 orphan finding, 51 orphan runs |
| Knowledge quality | 15 | **5** | 2,342/2,921 computed; 579 zero-vector rows carry scores; 0 VERIFIED; 0/2,342 scores reproduce the documented formula |
| Hunting pipeline | 25 | **4** | 24/3,252 tasks done; 671 completed runs on tasks still `todo`; 528 `running`; 18/133 findings validated |
| Skills | 10 | **3** | 24/70 classes covered; 0/38 with frontmatter; 0/38 full contract; 13 unreferenced; duplicate okta |
| Documentation | 5 | **2** | Docs claim 20 skills / 264 hunts / 85 tables / 272 evidence; actual 38 / 285 / 96 / 273 |
| Governance | 10 | **8** | V2 content intact, audit seq-1 gap documented and approved; 2 bugbounty hunts lack auth receipts |
| **Total** | **100** | **55** | **Caution — not production-ready** |

---

## 2. What I ran

```text
python -m pytest tests/ -q
  137 passed, 14 subtests passed in 9.01s

python -m compileall -q lib orch wks
  exit 0

import lib.hunting, lib.skill_resolver, lib.quality,
       lib.autonomous, lib.orchestration
  ok

PRAGMA integrity_check / foreign_key_check on db/v3_wks.db
  ok / empty

Row counts, state distributions, task/run reconciliation,
quality formula recomputation, skill frontmatter + section scan
```

No `INSERT`/`UPDATE`/`DELETE` was run against `v3_wks.db`. The report file is the only new file.

---

## 3. Red — pipeline does not persist its own work

This is the headline issue. The engine has completed 746 agent runs, but the task table almost never reflects it:

| Check | Count |
|---|---:|
| Tasks total | 3,252 |
| Tasks `done` | **24** (0.74%) |
| Tasks `todo` | **3,228** (99.26%) |
| Agent runs total | 1,395 |
| Runs `completed` | 746 |
| — of which task is still `todo` | **671** |
| — of which task row is missing | **51** |
| — of which task is `done` | 24 |
| Runs `running` (no `finished_at`) | **528** |
| Runs `timeout` | 97 |
| Runs `failed` | 24 |

- **671 completed runs are sitting on tasks still marked `todo`.** That is the exact “appended output but never called `set_status`” defect from the V2-era improvement plan. The current `lib/hunting.py` does call `store.set_status`, but the historical data was never backfilled.
- **528 runs are stuck `running`**, oldest 2026-10-04, newest 2026-12-03 17:32; none has `finished_at`. These are stale, not active — no run started in the last ~10 hours.
- 649 runs total are non-terminal (528 running + 97 timeout + 24 failed).
- **18/133 findings are `validated` (13.5%)**, against the improvement plan’s ≥50% criterion. The 18 each have a `validator_run`, but **0/18 have `validation_json` or `report_path`** — the detailed L1–L6 payload is not stored, so the validated status cannot be audited from the finding row alone.
- **156/285 hunts are at `NEXT_CYCLE_STATE`** (426 cumulative cycles; last transition 2026-11-29 22:13). They are resumable by design, not necessarily broken, but no cycle has run since 2026-11-29 for that group.
- 1,841 open hypotheses, 126 queued revalidations, 143 `learning_gap` rows vs 40 `learning_research` rows.
- The `fallback_test_1` test hunt still holds 5 `todo` tasks and 2 completed runs in the production queue.

**Important caveat:** the 137 tests contain **zero references to `hunting` or `HuntRuntime`**. The green suite is a static/quality gate; it does not exercise the 671-run discrepancy.

---

## 4. Amber — quality data is not trustworthy as an average

| Metric | Value |
|---|---:|
| Quality rows | 2,921 |
| `COMPUTED` with non-zero dimensions | 2,342 |
| `UNCOMPUTED` with **all ten dimensions = 0** | **579** |
| Mean score, all rows (nominal) | 0.8582 |
| Mean score, computed rows only | **0.8753** |
| Mean score, zero-penalized (579 → 0) | **0.7018** |
| `VERIFIED` items | **0** |
| `discovered` / `PENDING` / `REJECTED` | 2,596 / 324 / 1 |
| Computed scores matching `round(sum(dims) * 0.1, 4)` | **0 / 2,342** |

- The 579 `UNCOMPUTED` rows have **every dimension zero**, but scores from **0.368 to 0.97** (mean 0.7887). A score of 0.8 with no dimension evidence is not a quality assessment; it is a stale/legacy value.
- The current `assess_item_quality()` formula (`sum(dims) * 0.1`) does not reproduce any of the 2,342 stored scores. The stored values are slightly higher and consistent with a different weighting or a pre-update dim set, but the code and data disagree.
- The nominal 0.8582 should not be quoted as knowledge quality. The evidence-backed figure is 0.8753; the zero-penalized figure is 0.7018; the verified figure is 0.

---

## 5. Amber — skill coverage is far below the taxonomy’s claim

| Check | Value |
|---|---:|
| `bug_class` rows | 70 |
| Classes the resolver can map to an existing skill | **24** (34%) |
| Classes with no resolvable skill | **46** |
| Skill files on disk | 38 |
| Skills with YAML frontmatter | **0 / 38** |
| Skills with all 12 contract sections | **0 / 38** (average 7.66/12) |
| Skill dirs referenced by a class mapping | 25 |
| Skill dirs unreferenced | 13 |
| Duplicate `okta-attack` | 2 (`offensive/identity/`, `offensive/redteam/ad/`) |

- The skills are legacy markdown with `# Skill: …` headings, not the frontmatter-plus-12-sections contract in `SKILLS_ARCHITECTURE_AND_QUALITY_REPORT.md`.
- 46 classes have no skill file, including all 15 AD, 15 network and 2 infrastructure classes.
- 13 skill files are not referenced by any class mapping; they are either extras (fuzzing, recon, HTTP basics, CMS, API security, etc.) or the duplicate okta pair.
- The report says “20 active skills” and “4 offensive”, but its own table lists 7 offensive rows. The docs are internally inconsistent as well as stale.

---

## 6. Amber — reports and docs are stale

| Document says | Actual |
|---|---|
| 20 active skills | 38 `SKILL.md` files |
| 264 hunts | 285 hunts |
| 85 tables | 96 non-sqlite tables |
| 272 evidence rows | 273 evidence rows |

The `POST_CLOSURE_VERIFICATION_REPORT.md` is otherwise detailed and its 137-test claim is accurate, but the counts were not updated after later data/skills changes.

---

## 7. Green — what is actually solid

- **Tests:** 137 passed, 14 subtests, 0 failures; 9.01 s.
- **Compilation/imports:** `compileall` clean; `lib.hunting`, `lib.skill_resolver`, `lib.quality`, `lib.autonomous`, `lib.orchestration` import cleanly.
- **Canonical DB:** `PRAGMA integrity_check` = `ok`; `foreign_key_check` = empty; 96 tables, 151 indexes.
- **Core tables are internally sized:** 2,921 items, 2,921 quality rows, 70 bug classes, 273 evidence, 133 findings, 285 hunts, 1,395 agent runs, 3,252 tasks.
- **V2 reference:** `cyber/db/wks.db` opens with 79 tables, 2,921 items, 246 evidence, 133 findings, 70 classes, 264 hunts, `integrity_check` ok — matching the Phase 3F counts. I ran no writes; its mtime moved during read-only opens (likely WAL checkpointing), and the content counts still match.
- **Audit governance:** the missing `seq=1` is documented and approved under Option A; the canonical DB was not rewritten to fabricate the event. The two `audit_log` rows present are synthetic test entries (actor `test`, ts 2024-01-01) — an amber data-completeness note, not a fabrication.
- **V2/V3 separation:** the isolated-store tests pass and the V2 content counts still match.

---

## 8. Fix order

1. **Reconcile `agent_run` → `task` status (highest value, lowest risk).** Inspect `output_json` for the 671 completed-on-`todo` runs before marking anything `done`; do not auto-complete on run status alone. Close or reclassify the 528 `running` and 97 `timeout` runs. Expect the queue to drop from 3,228 `todo` to a much smaller set.
2. **Fix the 579 quality rows.** Either recompute dimensions from source evidence or set `score=0` and `dims_state='UNCOMPUTED'`. Then recompute the 2,342 stored scores with one documented formula and add a test that asserts the formula. Do not let a non-zero score exist with all-zero dimensions.
3. **Make `VERIFIED` require evidence.** Add a check that `validated` findings have non-empty `validation_json` and a `report_path`, or explicitly define `validator_run` as sufficient. The current 18 validated findings cannot be audited without it.
4. **Add engine tests.** A test that runs `HuntingEngine.cycle()` with a stub executor and asserts the task flips `todo → done`, refused dispatches are skipped, and `completion_decision` halts on `COMPLETE_HUNT`/`PAUSE`. The current suite would pass with the write-back bug present.
5. **Close the two bugbounty auth gaps.** `score.08` and `score.12` (`acme-bounty`, `app.acme.test`) are in `INITIAL_PLAN` with no `hunt_authorization` receipt. Either add the receipt or mark them synthetic. The other 140 no-auth hunts are mostly local labs (`127.0.0.1`, `hermetic-loopback-test`, `Operator lab`); classify them explicitly rather than leaving the gap implicit.
6. **Close the skill gap or downgrade the taxonomy.** 46 classes have no skill. Either port the 15 AD / 15 network / 2 infra classes or change their `bug_class.status` from `mature` to `planned` so the matrix does not advertise skills that do not exist. Fix the 13 unreferenced files and the duplicate okta pair.
7. **Refresh the reports** (20→38, 264→285, 85→96, 272→273) and the offensive-skill count.

---

## 9. Bottom line

CyberMes V3 is **not broken at the code/test layer**, and its schema, migration and governance documents are serious. It is **not healthy as an operating knowledge/hunting system**: the queue is 99.3% `todo`, 671 completed runs were never written back, 528 agent runs are stale, 579 quality rows carry unsupported scores, and only 24 of 70 classes have a real skill. The score is **55/100** — a solid foundation with an execution/data pipeline that needs reconciliation before any production claim.

*All numbers above are from the live `db/v3_wks.db` and `skills/` tree at 2026-12-04 ~03:55 EET. No canonical data was modified.*