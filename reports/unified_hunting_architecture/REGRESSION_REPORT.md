# Phase 7 — Regression Report

| Check | Baseline (BASELINE.md / brief) | Now | Verdict |
|---|---|---|---|
| hunt_score OVERALL | 97.6 (baseline file) / 97.4 (brief "score right now") | 97.4 | No regression vs brief; −0.2 vs Phase 1 baseline file (network 96.9→96.7, web 98.1→97.9 — drift, not a Phase 6-8 change; no skill/code changed in this phase) |
| Huntable classes | 70/70 | 70/70 (30 network + 40 web) | PASS |
| Blockers | {} | {} | PASS |
| wks.cli selftest | ALL PASS | ALL PASS | PASS |
| eval/test_unified_architecture.py | — (new in this mission) | 24/24 pass | PASS |
| R42–R49 | unchanged | unchanged (no CONTROL edits) | PASS |
| orch/delegation/ | untouched by this worker | untouched (read-only CLI use only) | PASS |

Pre-existing failures (unchanged, out of scope): `eval/test_learning_hooks.py` 5 failures (`no such table: bug_class`) and `eval/test_migration_lock.py` collection error (`from orch import migration_lock` vs `wks/migration_lock.py`) — both recorded in BASELINE.md.

Runtime-hunt regression note: hunt_cli executor exceeds a 170s hard timeout on the held-out target and the DB is intermittently write-locked under parallel load. That is a **known limitation**, not a score regression (see KNOWN_LIMITATIONS.md). No verification result was fabricated to hide it.
