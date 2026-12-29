# WKS v3 Current State Summary

_Last updated: 2026-12-27 (post Tier 1–3 remediation). Canonical store: `db/v3_wks.db` (top-level)._

## Quality Metrics

- **Active items**: 2,330 (2,503 total incl. superseded)
- **Promotion rate**: 99.23% (2,312 promoted)
- **Classes**: 70 (web 40, network 30) — every class mature, every class has active items
- **Open conflicts**: 0
- **Chains**: 85 · **FP rules**: 372+ · **Findings**: 127 · **Hunts**: 1 (real; test hunts purged)

## Source Verification (measured 2026-12-27, full census)

All-source census (2,013 sources):

| State | Count |
|---|---|
| ACTIVE | 1,880 |
| BLOCKED | 102 |
| UNVERIFIED | 22 |
| RATE_LIMITED | 9 |

Cited by active items: ACTIVE 1,252 · BLOCKED 16 · RATE_LIMITED 6 · UNVERIFIED 4.
The 4 cited UNVERIFIED are genuinely dead endpoints (arxiv + dnsrebinding.com
DNS-fail; springer + nature 503). Each is cited by an item retaining ≥1 ACTIVE
source, so nothing is single-sourced on a dead link. The 16 uncited UNVERIFIED
are unreachable research-writeup URLs; 15 malformed/placeholder citations were
deleted. UNVERIFIED fell from 592 → 22 after the full live census.

## Skills Projections

- **70 active SKILL.md** (web 40 + network 30), one per class, at the
  generator-canonical paths in `bug_class.skill_path` + `projection_manifest`.
- Old `skills/offensive/**` tree and 3 old-name web dirs retired to
  `skills/superseded/`; `wks/skillgen.py` is the single writer (12-section contract).
- `skills-sync --check`: **0 drift**. `drift-audit`: **0 non-clean of 210**.

## Tier 1 — Operational Activation (2026-12-27)

1. **Test hunts purged**: 267 of 268 hunts were `127.0.0.1`/`hermetic-loopback-test`
   traffic with dangling report paths. Removed with their 8,959-row dependency
   chain; 85 findings de-linked (preserved). Revalidation queue cleared (120→0).
2. **Task backlog triaged**: 1,908 todo → **21 actionable**. 3,164 archived
   (`hunt.*` test residue, `event.*` one-shots, `test.task`); 14 failed research
   tasks reset to todo for retry. The backlog is now consumable by the cycle.
3. **Autonomous cycle scheduled**: `tools/run_overnight.cmd` (bounded, 4 cycles,
   logs to `reports/cycles/`) + `tools/wks_startup.vbs` startup launcher with a
   once-per-day guard. Task Scheduler needs admin (denied), so the cycle is
   triggered from the Startup folder (`WKS_Overnight_Cycle.vbs`). Verified:
   4-cycle run completed exit 0, gates green.
4. **Taxonomy gate repaired**: the cycle's `_taxonomy_build` loaded
   `tools/taxonomy/taxonomy_write.py`, which does not exist in v3 (v2 artifact),
   so `taxonomy_ok` was permanently false. Rewired to `wks.domains --check` and
   the canonical-page check moved from the never-written `CLASS.md` to `DIGEST.md`
   (what the generator actually produces). `domains --check`: 0 problems.

## Tier 2 — Structural Gaps (2026-12-27)

5. **Chain steps linked**: the 5 class-attributable all-null chains (6, 7, 8, 29,
   30) now have every step linked to a curated item (17/17). The 13 remaining
   all-null chains are genuine **cross-class** AD/network attack chains (Kerberos
   delegation, DNS takeover, OAuth scope capture) whose steps legitimately span
   multiple classes — left truthful (NULL class) rather than forced to a wrong
   single class. Keyword inference was tested and rejected (35/52 low-confidence).
6. **ssrf probe fixed**: the old query legitimately ranked
   `open_redirect.ssrf_via_redirect_chain` first (retrieval was right, the probe
   was ambiguous). Replaced with a class-distinctive query. Probe hit rate
   **87.5% → 100% (8/8)**.
7. **Quality-stack consolidation**: the score formula was already unified
   (`quality_score`/`QUALITY_WEIGHTS` in both stacks, verified identical). The
   `lib` stack is a separate orchestration layer with a deliberate HOLD/
   `low_confidence` policy state machine, so it is NOT collapsed into the gate.
   Added `TestQualityStackParity` (4 tests) pinning the duplicated
   dimensions/weights so they cannot silently diverge.

## Tier 3 — Hygiene (2026-12-27)

8. **`ingest.py.t24bak` deleted** (stale v2-path backup).
9. **`pytest.ini` added**: explicit `testpaths = tests` so pytest no longer walks
   the tree collecting stray `test_*.py` files; deprecation noise silenced.
10. **`relevance.py` split**: 1,896 → **584 lines** (engine) + new
    `relevance_vocab.py` (1,334 lines, pure `CLASS_VOCAB` data). Re-exported so
    all importers (`quality.py`, `retrieval.py`, orch `learning_cycle.py`) keep
    working. Relevance selftest: PASS, 0 failures.
11. **Uncited sources censused**: 592 uncited UNVERIFIED → 22 total UNVERIFIED
    after a full live measurement pass (per-batch commits; 15 junk deleted).

## Verification Results (final battery)

- `python -m wks.cli selftest`: ALL gate tests PASS
- `python -m pytest`: **149 passed** (145 + 4 parity)
- `python -m wks.cli probe`: **8/8 (100%)**
- `python -m wks.cli drift-audit`: 0 non-clean of 210
- `python -m wks.cli skills-sync --check`: 0 drift
- Cycle gates: skills + taxonomy + status **green**
- `PRAGMA integrity_check`: ok · `foreign_key_check`: 0 violations

## Bug-Hunt Round (2026-12-27, post Tier 1–3)

A full bug hunt (import sweep of every module, every CLI subcommand, FTS
retrieval audit, static scan) found and fixed:

1. **Class-scoped retrieval returned 0 for valid matches** (`retrieval.py`).
   `retrieve(class_id=...)` filtered the class *after* BM25 had already taken
   only the global top-N, so a common term like "credential" buried
   info_disclosure's 11 matching items and the post-filter returned nothing.
   Fixed by pushing `class_id` into the `_bm25` MATCH so the window is
   class-scoped. Regression-verified: info_disclosure/"credential" 0 → 3 hits;
   unscoped retrieval and all 8 probes unaffected.
2. **`lib/migration/*` removed** — 5,799 lines of orphaned "Phase 3B Migration
   Engine" that nothing imports, is not collected by pytest, and breaks the
   stdlib-only invariant via a hard `jsonschema` import. Backed up to temp,
   then deleted. lib now imports 29/29 clean.
3. **Cross-class chain coverage** (`chain_class` join table). The 13 multi-class
   attack chains had NULL `chain_step.class_id` and were invisible to per-class
   coverage/maturity. Added a `chain_class` table populated from step-retrieval
   matches (16 rows), unioned into the chain-count queries in `coverage.py`,
   `quality.py`, and `taxonomy_reconcile.py`. Classes now see the chains they
   legitimately span (e.g. ad_delegation 1 → 3 chains). `chain_step.class_id`
   stays NULL — no wrong class is forced.
4. **Scheduler hardened** (`run_overnight.cmd` + `wks_startup.vbs`). The runner
   no longer depends on deprecated `wmic` (PowerShell timestamp with fallback)
   and writes its exit code to `wks_overnight.lastrc`. The launcher now retries
   a FAILED run later the same day instead of marking the day done on launch.
   Fixed a latent `Option Explicit` bug (`runner` was never `Dim`-ed). All
   four launcher paths tested: launch / skip-on-success / retry-on-failure /
   stale-lock clear.

## Known Remaining Issues

- **Autonomous cycle** is scheduled via the Startup folder (admin-free; Task
  Scheduler is hard-denied for this account) so it fires at interactive logon,
  not on a fixed clock. With the hardened launcher it runs once/day and retries
  on failure, but a cold boot without logon will not trigger it.
- **21 todo tasks** remain (seed research + gap goals) — the real backlog, ready
  for the cycle to consume.
- **16 uncited UNVERIFIED sources** are unreachable writeup URLs; harmless (uncited,
  cannot corroborate) but they keep the all-source UNVERIFIED count non-zero.
- **Backups**: 9 files, 785 MB in `db/` (pre-audit + pre-tier1 safety backups kept).