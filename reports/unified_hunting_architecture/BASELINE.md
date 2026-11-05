# Phase 1 Baseline — Unified Hunting Architecture

**Generated:** 2026-11-04
**Workdir:** `C:/Users/Administrator/.hermes/cyber` (`WKS_ROOT` as above)
**Purpose:** Reproducible baseline all later phases must never regress. Commands were run exactly as listed; exit codes are the real process exits.

---

## 1. `tools/measure_axes.py` — exit 0

```
MEASURED AXES (no constants)
  RETRIEVAL : {"probes": 8, "passed": 8, "no_knowledge": 0, "hit_rate_pct": 100.0, "retrieval": 1.0, "records": 8, "median_hits": 3}
  FRESHNESS : {"sampled": 140, "total_urls": 942, "alive": 140, "alive_rate": 1.0, "codes": {"200": 140}}
wrote knowledge/materials/measured_axes.json
```

| Axis | Value |
|---|---|
| Retrieval probes passed | 8 / 8 |
| Retrieval hit rate | 100% (retrieval = 1.0) |
| Median hits | 3 |
| Freshness sampled | 140 / 942 URLs |
| Freshness alive | 140 / 140 (100%, all HTTP 200) |

Note (from tool): 401/403/405 counted ALIVE (paywalls/WAF/bot blocks, not dead pages).

## 2. `tools/hunt_score.py` — exit 0

```
retrieval measured: 1.000   freshness measured: 1.000
  network    score  96.9 / 100     huntable classes: 30 / 30   blockers: {}
  web        score  98.1 / 100     huntable classes: 40 / 40   blockers: {}
  OVERALL    score  97.6 / 100
wrote research/hunt_readiness.json
```

| Domain | Score | Huntable |
|---|---|---|
| network | 96.9 / 100 | 30 / 30 |
| web | 98.1 / 100 | 40 / 40 |
| **OVERALL** | **97.6 / 100** | **70 / 70** |

No "NOT HUNTABLE" entries.

## 3. `python3 -m wks.cli selftest` — exit 0

`ALL WKS GATE TESTS PASS` — gates T1–T23 (all blocks shown passing, including T20 builder-host publisher folding, T21 dead-citation sweep, T22 skill-projection freshness, T23 foreign-corpus projection refusal). No failures.

## 4. `eval/` suite — NOT fully green (pre-existing failures, recorded so Phase 2 does not inherit blame)

| Invocation | Result |
|---|---|
| `python3 -m pytest eval/ -q` (python3 3.14.9) | `No module named pytest` — pytest lives in the Hermes venv Python 3.11, not python3 |
| Venv pytest on full `eval/` | **Collection error, exit 2:** `eval/test_migration_lock.py` imports `from orch import migration_lock`; the module lives at `wks/migration_lock.py`, not `orch/` |
| Venv pytest `--ignore=eval/test_migration_lock.py` | **182 passed, 5 failed (exit 1)** in 16.86 s |

The 5 failures are all in `eval/test_learning_hooks.py` (`test_capture_then_refused_on_verify`, `test_after_triage_false_positive`, `test_during_testing_reports_priors`, `test_verify_requires_evidence_and_origin`, `test_verify_merges_descriptor_not_replaces`) — each is `sqlite3.OperationalError: no such table: bug_class` from `wks/store.py:382` via `make_scratch()` (`wks_store.upsert_class(...)` before schema creation). These are pre-existing; Phase 1 made no code changes.

## Side effects of baseline commands (tool-owned writes, not Phase 1 artifacts)

- `tools/measure_axes.py` → `knowledge/materials/measured_axes.json`
- `tools/hunt_score.py` → `research/hunt_readiness.json`
- `wks.cli selftest` → sandbox temp dirs only (sets its own `WKS_ROOT`)

## Backup

`backups-20261104/skills-tarball-20261104-phase1-baseline.tar.gz` (9.1 MB, sha256 `b0c0425590eb93d4eab7935d9d74d5a70ab4c6a43f33e240364e1193c337f6e9`) — taken before any Phase 1 write. No skill, code, or CONTROL file was modified.

## Baseline that later phases must never regress

- `OVERALL hunt score ≥ 97.6`, web 40/40 + network 30/30 huntable, blockers `{}` in both domains
- Retrieval hit rate 100% (8/8), freshness alive 100% (140/140)
- `wks.cli selftest` exit 0
- eval: 182 pass / 5 fail (learning_hooks) + 1 collection error (migration_lock import) — any new failure beyond these is a regression
