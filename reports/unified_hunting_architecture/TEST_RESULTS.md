# Phase 7 — Test Results

Date: 2026-11-04 · `python -m unittest eval.test_unified_architecture -v`

Note: the file already existed (327 lines) with 24 tests; the docstring claims 28 — that count is wrong and is left as-is (noted here rather than silently edited). pytest is unavailable in both interpreters on this host (`No module named pytest` in python3 3.14.9 and in the Hermes venv), so unittest is the runner. No test file was recreated; coverage was verified as-is.

## Results: 24/24 PASS in 0.987s

| Group | Tests | Result |
|---|---|---|
| Routing: SQLi/authz canonical, cross-domain, ambiguous unknown class, missing capability, unauthorized ambiguous grant | 01–06 | pass |
| Dynamic loading: correct skill, cycle rejected, missing dep degraded, duplicate suppressed | 07–10 | pass |
| Delegation: parallel/disjoint, dup-prevention, contradictory→sequential, single | 11–14 | pass |
| OMH: probe honest (`omh_todo_available=false`), fallback never pretends (`plan_source=fallback` + reason) | 15–16 | pass |
| Feedback: FP preserved, miss preserved, merge-not-delete, interrupted captured | 17–20 | pass |
| Security: scope reject, bad provenance → UNKNOWN fail-closed, hunt-id reuse refused, gate fail-closed on missing finding | 21–24 | pass |

Command/output tail: `Ran 24 tests in 0.987s — OK`, exit 0. ResourceWarnings about unclosed sandbox sqlite connections only (cosmetic).

## Other suites (exact)
- `python -m wks.cli selftest` → `ALL WKS GATE TESTS PASS` (T1–T23), exit 0.
- `python tools/hunt_score.py` → OVERALL 97.4/100, network 96.7 (30/30), web 97.9 (40/40), blockers `{}`.
- Full `eval/` suite was not re-run in this phase (baseline: 182 pass / 5 pre-existing failures in `test_learning_hooks.py` + 1 collection error in `test_migration_lock.py`); no code in those areas was changed here.
