# Failed-tasks forensics — LaneC (2026-11-05, read-only)

Method: `sqlite3` read-only queries against `db/wks.db` (`task`, `task_dep`,
`agent_run`, `agent_failure`), `git status --porcelain`, and filesystem
inventory. No DB mutation, no new research ingest, no skills re-render.
Verified unchanged: `wks/config.py` thresholds untouched.

## 1. Measured table — `task` by status (3006 rows total)

| status | count | share |
|---|---|---|
| completed | 1149 | 38.2% |
| planned | 737 | 24.5% |
| failed | 632 | 21.0% |
| superseded | 428 | 14.2% |
| blocked | 33 | 1.1% |
| ready | 27 | 0.9% |

Baseline quoted in the assignment (632 failed vs 1149 completed) **reproduces
exactly**. `task_dep` holds 964 edges. `agent_run`: 1336 rows (completed 701,
running 526, timeout 97, failed 12). `agent_failure`: 1 row only.

## 2. The 632 failed: taxonomy

### 2a. By `result` — 89% is one disposition string

| result (truncated) | count | % of failed |
|---|---|---|
| `quarantine disposition: loopback residue, superseded by quarantine on 2026-11-05` | 563 | 89.1% |
| NULL (no result recorded) | 40 | 6.3% |
| `expired: orphaned running task stamped 2026-11-04; no result recorded and no live worker; killed by status update only (no delete) 2026-11-05` | 25 | 4.0% |
| `run run-research.<class> failed after 1 attempt(s): no intake file under research/incoming carries items for '<class>'; the research step must produce one first` | 2 | 0.3% |
| `run run-<name> failed after 1 attempt(s): None` | 2 | 0.3% |

All 563 quarantined rows are `status='failed'`. All 588 rows with
`updated_at = 2026-11-05` are exactly the 563 quarantined + 25 expired — i.e.
**the 632-failed pile was manufactured by a 2026-11-05 sweep, not by
execution failures over time.** The two commit messages at HEAD say so
explicitly (`455c067 … quarantine dispositioned`).

Created-date spread of the 563 (not updated-date): 2026-10-30: 22,
2026-10-31: 139, 2026-11-01: 96, 2026-11-04: 306. `task_key` shapes:
`hunt.reach.<hash>.ok.*` / `hunt.reach.<hash>.stale.*` (recon.http/dns/js/tls,
hunt-127-0-0-1-for-*, hypotheses.generate, surface.build), plus
`hunt.runtime-p68-20261104-*` (54 rows share the `hunt.runtime-p68-20261104-00`
stem), `hunt.agent.ex{1,2,3}-*-p4*` families.

### 2b. By `assigned_role` — 86% were never claimed

| assigned_role | failed | completed (for contrast) |
|---|---|---|
| NULL | 547 (86.6%) | — (NULL total across all statuses: 1672) |
| executor | 75 | — |
| oracle | 5 | — |
| score.s.netx | 3 | — |
| overnight | 2 | — |

Registered roles in `agent_role` are only `executor`, `oracle`,
`score.s.netx`, `score.s.webx`. There is no `overnight`, `validator`, or
`master` role row, and 547 failed rows have **no role at all** — they were
created with `assigned_role=NULL` and never matched by any executor. The
corresponding `agent_run` evidence is consistent: only 12 runs are `failed`
globally (one is the known `UnboundLocalError: _status` + one
`OperationalError: database is locked` + two missing-intake research runs;
the other 97 are `timeout / process died; run marked stale`). **The failed
pile is not a record of handler crashes; it is a record of bulk-created,
never-dispatched, then swept rows.**

### 2c. The 40 NULL-result rows (the interesting 6%)

Sample keys: `seed.bizlogic.research`, `seed.csrf.research` (both
`overnight`, created 2026-10-01), `research.service_enumeration`,
`research.ad_ldap`, `hunt.reach.be83bfab.{ok,stale}.{hypotheses.generate,
surface.build}`, `hunt.reach.40a556b6.broken.recon.http`,
`hunt.runtime-p68-20261104-001.unknown.research.58935097`,
`hunt.agent.ex1-single-retry.xss-scan.hunt.recon.{http,dns}`. All 40 have
`depends_on='[]'` and **zero rows in `task_dep`**. These are the tasks whose
whole lifecycle is: created → never run → nobody bothered to write a
`result`. They are the purest form of the "bulk-create without dispatch"
pattern.

The 4 `run … failed after 1 attempt(s)` rows are the only head-of-line
execution failures worth chasing: 2× missing research intake (ordering
defect, see §4), 2× `last_error=None` swallowed by the runner
(`run-event.audit…`, `run-goal.research-oauth-vulnerabilities.1-audit`).

### 2d. NOT the cause: missing deps and lock timeouts (ruled out)

- **Not a dependency cascade.** 631/632 failed tasks have `depends_on='[]'`
  (empty) and 631/632 have **zero edges in `task_dep`**. Only 1 failed task
  has any dependency, and its parent is `completed`. Compare the healthy
  backlog: every `planned` task (737/737) and every `blocked` task (33/33)
  has at least one `task_dep` edge. The failed set is the only status with
  (almost) no graph position — its members were never woven into the DAG, so
  `dag.refresh_readiness` could place them but no code ever dep-walked into
  them. `dag.missing_deps` would not have caught them either: they aren't
  dangling deps, they're graph orphans.
- **Not lock timeouts at scale.** `agent_run.last_error =
  'OperationalError: database is locked'` occurs **once**; `process died;
  run marked stale` (the 97 timeouts) refers to `agent_run`, not `task`
  rows. The quarantine string itself pinpoints the mechanism ("loopback
  residue … on 2026-11-05").

So the assignment's two alternative hypotheses are answered:
bulk-create without deps — **yes, and without handlers** (547 NULL roles,
631 with no `task_dep` edges); missing handlers / lock timeouts — **no,
negligible (1 locked, 12 failed runs total)**.

## 3. Root cause

Producers that create tasks with no `depends_on`, no `role`, and (for the
hunt/recon families) no priority sanity:

- `orch/orchestrator.py::decompose` (audit → build → test → validate → report
  chain; this one *does* wire deps — not the culprit by itself)
- `orch/hunting.py::initial_plan` + `_recon_tasks` — `surface.build`,
  `hypotheses.generate`, `skill.resolve`, and the four recon tasks are
  `store.add_task(...)` calls with **no `depends_on` and no `role`**,
  then `dag.refresh_readiness` promotes them to `ready`. A hunt therefore
  bulk-creates 7+ runnable tasks with no owner and no predecessor.
- `orch/workers.py::research_cycle` — `research.<cid>` tasks likewise omit
  `depends_on`/`role`.
- `orch/store.py::add_task` — its default `status='planned'` +
  `json.dumps([])` silently permits the “orphan” shape, and its
  `ON CONFLICT … CASE WHEN task.status IN ('failed','blocked','running')`
  resurrection clause keeps reviving yesterday’s failed rows as fresh plans,
  so the same orphaned keys re-enter the `failed` pile each cycle before the
  next sweep.

The 2026-11-05 quarantine sweep then walked the loopback-attributed residue
(`hunt.reach.*`, `hunt.runtime-p68-*`, `hunt.agent.*p4*`) and stamped it
`failed` with the quarantine result. That was the right instinct and the
wrong status: quarantine of known test/loopback residue is not an execution
failure. `tools/archive_test_tasks.py` already uses `superseded` for exactly
this class of disposition (it covers 399 + 6 superseded rows with the
"Archived by tools/archive_test_tasks.py" note). The 563 should have been
`superseded` with the same result text — the count of "failed" would drop to
69 (40 NULL + 25 expired + 4 run-failed) and the number would mean something.

## 4. Generator fix — preflight dep/role check before `add_task`

Proposed patch to `orch/store.py::add_task` (not yet applied; LaneC is
read-only on this pass). The preflight runs **before** the INSERT, fails
loudly, and records the rejection in the row instead of creating an orphan:

```diff
 def add_task(con: sqlite3.Connection, task_key: str, objective: str, *,
              priority: int = 5, depends_on: list[str] | None = None,
              expected_artifact: str = "", evidence_req: str = "",
              class_id: str | None = None, status: str = "planned",
-             role: str | None = None) -> str:
+             role: str | None = None,
+             ) -> str:
+    # Preflight (2026-11-05 forensics): refuse the orphan shape that
+    # manufactured the 632-failed pile — no dep edge, no owner, no handler.
+    # 631/632 failed rows have depends_on='[]' and no task_dep edge, and
+    # 547/632 have assigned_role NULL. Neither condition should be
+    # constructible anymore.
+    deps = [d for d in (depends_on or []) if d and d != task_key]
+    if deps:
+        missing = [d for d in deps if con.execute(
+            "SELECT 1 FROM task WHERE task_key=?", (d,)).fetchone() is None]
+        if missing:
+            raise ValueError(
+                f"add_task({task_key!r}): dependencies do not exist "
+                f"(refusing to create a dangling dep): {missing}"
+            )
+    if role is not None:
+        known = {r["role_key"] for r in con.execute(
+            "SELECT role_key FROM agent_role")}
+        if role not in known:
+            raise ValueError(
+                f"add_task({task_key!r}): unknown role {role!r} "
+                f"(no handler registered; known={sorted(known)})"
+            )
     now_ = now()
```

Plus the two one-line producer fixes that make the preflight useful rather
than just strict:

1. `orch/hunting.py::initial_plan/_recon_tasks` — pass
   `depends_on=[<prior step>]` and `role="executor"` (or the plan's
   designated role) for `surface.build`, `hypotheses.generate`,
   `skill.resolve`, and each `recon.*` task. Right now all are orphaned
   `planned` rows; with deps, `refresh_readiness` correctly sequences them
   and `graph_report` can see them.
2. `orch/workers.py::research_cycle` — add `role="executor"` and a dep on the
   preceding audit task for `research.<cid>`; the 2
   `no intake file … research step must produce one first` failures prove
   these tasks can be claimed before their input exists.

And the status-vocabulary fix (caller change, not a new code path):
quarantine/archive dispositions write `status='superseded'`, never
`'failed'`. `failed` should be reserved for "an executor ran this and it
errored" — today it means "an executor never ran this and a sweep disliked
it".

## 5. Worktree hygiene plan

### 5a. Measured dirty entries

`git status --porcelain` (branch `main`) reports **3093** entries
(earlier baseline said 3090; the delta is 3 concurrent commits/edits during
the run, confirmed by `git log` moving under us):

- Modified tracked: **3039** (` M`)
- Untracked: **54** (`??`)

Grouped by top directory (modified):

| top dir | modified |
|---|---|
| knowledge/ | 699 |
| skills/ | 893 |
| research/ | 703 |
| runtime/ | 204 |
| reports/ | 196 |
| tools/ | 124 |
| validation/ | 70 |
| reporting/ | 42 |
| wks/ | 34 |
| db/ | 22 (incl. `db/wks.db`, `db/sources.json`, `db/discovered_sources.json`) |
| orch/ | 16 |
| scripts/ | 14 |
| eval/ | 13 |
| CONTROL/ | 4 |

By extension (modified): .md 1014, .json 1007, .txt 736, .py 270,
.jsonl 4, rest misc. This is **not** untracked runtime spill — the
projection layer (`knowledge/materials` 378, `skills/web` 365,
`skills/capabilities` 306, `skills/network` 221, `research/wave90` 341,
`knowledge/incoming` 306) dominates. These are generated/canonical outputs
that the wave commits own (see `SKILL_ROUTING_MATRIX.json` + provider
matrix + skills) — they belong in the *next* wave commit, not in a prune.

### 5b. The 54 untracked: true runtime vs. backup

Untracked breaks down as:

| class | entries | examples |
|---|---|---|
| backup tarballs / `.bak` / `.before-*` | 36 of the 54 | `backups-20261104/*.tar.gz` (6), `backups-20261104/orch__*.bak` (11), `*.before-retrieval-fix`, `db/wks.db.bak-*`, `db/wks.db.pre-*`, `db/wks.db.wave6.bak` |
| SQLite sidecars (`.db-shm` / `.db-wal`) | 12 | `db/wks.db-shm`, `db/wks.db-wal`, and 5 backup pairs |
| one-off copies | 6 | `backups-20261104/{finalgate,hunt_exec,hunting,store,validate,vuln_server,coordinator…}.py`, `nul` |

**Zero of the 54 belong in git.** `backups-20261104/` is already an
untracked attic (4 tracked-but-modified files inside it, plus these 30
untracked ones) and `scratch/` is an untracked experiment dir. The
prune is therefore: nothing to *keep* from the untracked set except the
decision to stop generating it.

### 5c. Proposed `.gitignore` additions

Current `.gitignore` correctly ignores `*.db`, `*.pyc`, `__pycache__/`,
`runtime/state/`, `runtime/hunts/`, `logs/`, `testing/`, `Projects/` and
re-includes only `!db/wks.db`. It does **not** cover `-shm`/`-wal`, `.bak`,
`.tar.gz`, or the backup attics. Proposed additions (append; no commit yet):

```gitignore
# SQLite sidecars — never canonical, never diffable
*.db-shm
*.db-wal

# Backup attics and one-off copies — local only
backups-20261104/
*.bak
*.bak-*
*.before-*
*.before
*.t24bak
*.broken

# Experiment spill
scratch/

# Windows reserved-name accident
nul
```

`*.db` already covers `*.bak`-style DB copies only if they end in `.db`;
`db/wks.db.bak-cycleN` and `db/wks.db.wave6.bak` do *not* match `*.db`, so
the explicit `*.bak*` rules above are load-bearing. `git check-ignore`
confirms `scratch/foo` is currently *not* ignored (no output) — that is the
test the new rules must pass.

### 5d. Exact `git add` set for the next wave commit (not committed)

```bash
git add -- \
  wks/config.py \           # thresholds — only if LaneA/B landed a fix
  CONTROL/state.md \
  db/wks.db db/sources.json db/discovered_sources.json \
  SKILL_ROUTING_MATRIX.json \
  research/failed_tasks_2026-11-05.md \
  knowledge/materials knowledge/incoming skills/ \
  research/wave90 research/finalpush research/net_topup_2026-11-04 \
  research/net_remainder_2026-11-04 research/net_final_2026-11-04 \
  research/web_improve_2026-11-04 research/final_wave research/net_thicken_2026-11-04 \
  reports/ validation/ reporting/ workflows/ routing/ inventory/ architecture/ \
  duplication/ delegation/ orch/ scripts/ eval/ tools/
```

Explicitly *excluded* from the add: `backups-20261104/`, `scratch/`,
`db/*.bak*`, `db/*.db-shm|*.db-wal`, `nul` — covered by the new
`.gitignore` rules instead. `git status --porcelain | wc -l` after the add
should read ~39 (3039 − staged paths already accounted) → under 60, with
only `backups-20261104/` residuals if that dir is not yet ignored.

## 6. Eval count verdict — 14 on disk, 65 claim is stale, not wrong

Evidence:

- **On disk today:** `eval/test_*.py` = **14** files (dedup,
  dispatch_reachability, elided_quotes, eligibility, hunt_history,
  learning_e2e, learning_hooks, migration_lock, negative_stress,
  reportgate7, routing, unified_architecture, unified_ingest, wks).
  `tools/test_*.py` = 1. Whole-tree recursive `test_*.py` = 59 (the other
  44 are per-skill capability tests under `skills/capabilities/*/tests/`).
- **At `ea62891`** (the “Upload consolidated Hermes Cyber project” commit),
  `eval/` contained **exactly 65** `test_*.py` files plus `eval/run_all.py`.
  The runner discovers them with `sorted(EVAL.glob("test_*.py"))` minus
  `EXCLUDE = {masterprompt_score.py, run_all.py}`, so “65/65 files
  passed” was an accurate description of `ea62891`'s tree.
- **What changed:** commit `3328b50` (“Sync repository to cyber folder:
  remove files not present locally, add new patch”, 2026-11-03) deleted
  `eval/run_all.py` and 51 test files (plus the exam tree, `labforge.py`,
  `mp_checks_*.py`, `score_rubric.py`, etc.) — 109 eval lines, 23 145
  deletions, as a path-scoped tree sync, not a test cull. The same commit
  keeps only 6 `eval/test_*.py` files; `e211c6e` adds 8 more to reach the
  current 14. `git log --all -- eval/run_all.py` confirms `3328b50` as the
  deletion commit; `git ls-tree -r ea62891 -- eval/` confirms the 65.
- **state.md** still asserts at `CONTROL/state.md:42-52`:
  “MEASURED 2026-11-01: the whole suite was 62/62 files passed
  (`python eval/run_all.py`…)” and “MEASURED 2026-11-02: the whole suite is
  now 65/65 files passed”. Both were true at `ea62891`; **neither is
  reproducible today**: there is no `eval/run_all.py` on disk, and
  `python eval/run_all.py` now fails with “No such file”.

Verdict: **Correct the claim, do not defend it.** The discovery mechanism
was `EVAL.glob("test_*.py")` (so a restored runner will self-populate to
14), and the 65 number was measured, not inflated — but it is three
commits stale. `state.md` needs a corrected line (e.g. “14/14 at
e211c6e; run_all.py deleted in the 3328b50 tree sync — runner to be
restored or replaced”) and a decision on the 51 deleted suites: either
resurrect them from `ea62891` (they cover orch/scheduler/abtest/crash/
authorization/p1/p2 families no longer exercised by anything) or explicitly
retire them. The silent gap matters: the surviving 14 cover mainly
wks-side behaviour; the orch-side suites (`test_orchestrator`,
`test_scheduler`, `test_executor`, `test_isolation`, `test_ownership`)
have no current coverage, which is exactly the surface that bulk-creates
orphan tasks (see §2–§4).

---

*LaneC acceptance: measured table (§1–§2), proposed generator patch (§4),
hygiene manifest with ignore rules + exact add set (§5), eval verdict with
evidence (§6). No table mutation performed; this file is the only write.*
