# Phase 5 — OMH Lifecycle + Feedback Loop Report

**Date:** 2026-11-04 · **Workdir:** `C:/Users/Administrator/.hermes/cyber` · **Backup:** `backups-20261104/phase5-20261104/cyber-before-phase5.tar.gz` (taken before any Phase 5 write)

**Control law untouched:** No change to `CONTROL/` rules R42–R49, no Hermes Core change. R42 (OMH plan primary) is implemented as the planning layer; Cyber remains authority — every OMH result is a CLAIM through Cyber's gate.

---

## 1. Deliverable files (exact)

| File | Purpose |
|---|---|
| `orch/feedback/__init__.py` | Public exports |
| `orch/feedback/store.py` | Singular tables in `db/wks.db`: `hunt_feedback`, `omh_plan`, `maturation_record`, `maturation_ledger`, `promotion_request`, `skill_version_ledger`; stable IDs; **no DELETE helper — negatives never deleted**; `dataset` column separates tuning vs held-out |
| `orch/feedback/lifecycle.py` | OMH lifecycle wiring + explicit fallback; `probe_omh()`, `build_plan()`, `advance_todo()`, `detect_blocked()`, `replan()`, `aggregate_and_verify()` |
| `orch/feedback/maturation.py` | Controlled maturation: 10 sequential stages, per-stage evidence gates, eligibility, human-approval gate, 415-baseline guard, before/after ledger |
| `orch/feedback/metrics.py` | Public metrics — only measured values; unmeasured = `null` + `measured:false` |
| `orch/feedback/cli.py` | `python -m orch.feedback.cli {probe,plan,capture,mature,metrics,verify-synthetic,report}` |
| `orch/feedback/synthetic.py` | Synthetic end-to-end verification driver (tuning dataset only) |
| `orch/schema.sql` (appended) | Same 6 tables declared in the ORCH schema so fresh DBs match live DB |
| `wks/ownership.py` (modified) | 6 tables registered in `ORCHESTRATION_TABLES` (unmapped = writable by nobody; without this every write raises "not authorized") |
| `reports/unified_hunting_architecture/FEEDBACK_LOOP_REPORT.md` | This file |
| `reports/unified_hunting_architecture/phase5_synthetic_output.json` | Raw synthetic verification output |
| `reports/unified_hunting_architecture/phase5_fallback_probe.json` | Raw fallback probe output |
| `reports/unified_hunting_architecture/plans/phase5_synth_sqli_001.json` | Plan artifact for synthetic hunt |
| `reports/unified_hunting_architecture/plans/phase5_fallback_probe_001.json` | Plan artifact for fallback probe |

## 2. OMH lifecycle wiring

`objective → OMH plan (omh_todo, exactly one active) → skill identification (loadplan manifest) → dependency resolution → delegation strategy (Phase 4 contracts) → execution order → progress tracking → blocked-task detection + re-plan → result aggregation → completion verification → feedback analysis`

- **Plan:** `build_plan()` probes OMH (`orch.omh` + `orch.omh_cli` importable, `WORKFLOW_MAP` = ulw-context/plan/research/work/loop/qa). Todo is file/DB-backed with an exactly-one-active invariant asserted in code (`_assert_one_active`); `omh_todo` is a Hermes TUI tool, not a Python module, so the probe honestly records `omh_todo_available:false` and the cyber-side todo enforces the same invariant. Plan artifact + `omh_plan` row persist `plan_source`, todo, delegation (Phase 4 `WORKFLOW_MAP`), execution order (from loadplan), and loadplan manifest.
- **Skill identification / deps:** `LoadPlanner.plan()` + `check()`; manifest status, missing deps, cycles, budget are recorded — never silently truncated. Synthetic plan: status `degraded` (explicit, from loadplan), execution order starts `skills/web/sqli/SKILL.md, skills/capabilities/nosqli/hunt-nosqli/SKILL.md, …`.
- **Blocked + replan:** `detect_blocked()` reads failures + blocked tasks; `replan()` inserts a re-plan todo item and renumbers, preserving exactly-one-active.
- **Completion verification:** `aggregate_and_verify()` checks plan exists, `plan_source` recorded, todo invariant, feedback captured, gate outcomes present, loadplan recorded. Synthetic: all 6 checks `true`.
- **Explicit fallback (never pretend):** `OMH_UNAVAILABLE=1` (or import failure) → `plan_source=fallback`, `fallback_reason` logged in DB + artifact. Verified: fallback probe returns `plan_source=fallback`, `fallback_reason="OMH_UNAVAILABLE set; explicit fallback"`, and completion verification still passes all Cyber gates. Normal synthetic run: `plan_source=omh` (adapter reachable).

## 3. Feedback capture

`capture_feedback()` inserts one `hunt_feedback` row per hunt outcome (completed/failed/interrupted) with stable ID `FB-<hunt>-<hash>`, hunt/skill refs, signals, findings, FPs, misses vs ground truth, unresolved hypotheses, evidence quality, gate outcomes, routing mistakes, missing deps, failures, knowledge gaps, ground truth, classification, confidence, status, timestamp, `plan_source`, `dataset`. Re-capture merges lists — positives and negatives are never deleted. **Unsuccessful hunt ≠ no-vulnerability:** the synthetic hunt is `interrupted` with a preserved miss + FP + failure; the row is retained and drives a gap.

## 4. Controlled maturation (never auto-promotes)

Stages: `OBSERVED_GAP → RESEARCH → KNOWLEDGE_CANDIDATE → TECHNICAL_REVIEW → SKILL_UPDATE_PROPOSAL → REGRESSION_TESTING → ADVERSARIAL_VALIDATION → ELIGIBILITY_CHECK → APPROVED_PROMOTION → VERSIONED_UPDATE`

- Sequential only (skip refused — negative control verified: `SKILL_UPDATE_PROPOSAL → VERSIONED_UPDATE` refused with "must be REGRESSION_TESTING").
- Per-stage required evidence (e.g. RESEARCH requires `source_verified` + `evidence_provenance`; ELIGIBILITY requires a mode in AUTHORITATIVE/INVESTIGATION/HISTORICAL, and only AUTHORITATIVE may proceed; APPROVED_PROMOTION requires recorded human `approved_by`).
- Every advance appends a `maturation_ledger` row with before/after JSON.
- **415-baseline guard:** baseline capability count (`skills/capabilities/**/SKILL.md`) is recorded at gap creation (415) and re-checked at VERSIONED_UPDATE; drift without a ledger entry refuses promotion. Every promotion writes a `skill_version_ledger` row with before/after.
- Synthetic run **stops at SKILL_UPDATE_PROPOSAL** with a `promotion_request` in `PENDING` status. `skill_version_ledger` count = 0 (no promotion claimed). Regression/adversarial/eligibility are NOT claimed for the synthetic record.

## 5. Public metrics (only measured; tuning vs held-out separated)

From `compute_metrics()` on the live DB after the synthetic run (`phase5_synthetic_output.json` → `metrics_tuning` / `metrics_held_out`):

| Metric | Tuning | Held-out | Source |
|---|---|---|---|
| routing accuracy | 1.0 (1045 applied / 1045) | 1.0 | `hunt_skill_resolution` |
| selection precision | **not measured** (`null`) | not measured | no labelled selection ground truth in DB |
| load accuracy/utilization | 782 telemetry records | 782 (global telemetry) | `load_telemetry.jsonl` |
| dep resolution | missing deps total 0 | 0 | loadplan telemetry |
| delegation efficiency | 0.502 (586 completed / 1168) | 0.502 | `agent_run` |
| detection precision / recall / FP rate | 0.5 / 0.5 / 0.5 (tp=1, fp=1, fn=1, n=1) | **not measured** (`null`, n=0) | `hunt_feedback` ground truth |
| evidence completeness | 0.922 (95/103 findings with evidence, 178 rows) | 0.922 | `finding` + `evidence` |
| report readiness | by status: candidate 2, duplicate 10, rejected 46, validating 45 | same | `finding.status` |
| gap closure | learning_gap open 70 / resolved 51; maturation by stage: SKILL_UPDATE_PROPOSAL 1 | same | `learning_gap` + `maturation_record` |
| regression rate | regression 0, adversarial 0, versioned promotions 0, pending requests 1 | same | `maturation_ledger` + `skill_version_ledger` + `promotion_request` |
| maturity changes | 1 pending, 0 versioned | same | ledgers |

Held-out has zero feedback rows, so detection metrics are honestly `null` there — synthetic tuning data never counts as held-out evidence.

## 6. Verification (exact outputs)

**Synthetic end-to-end** (`python -m orch.feedback.cli verify-synthetic`, exit 0; full JSON in `phase5_synthetic_output.json`):

- Hunt: `phase5_synth_sqli_001` created (`lab_synthetic`, tuning).
- Plan: `plan_source=omh`, `loadplan_status=degraded`, execution order recorded; todo advanced 1→6.
- Feedback: `FB-phase5-synth-sqli-001-735c07809e9d`, outcome `interrupted`, classification `MISSED_VARIANT`, confidence 0.6 — negatives (miss, FP, failure) preserved.
- Completion: `ok=true`, all 6 checks true.
- Gap → Research → Candidate → Review → Proposal: all `ok=true`; research source-verified against `db/sources.json` (sqli: 2 URLs, e.g. `https://cwe.mitre.org/data/definitions/89.html`).
- Promotion request: `PROM-MAT-GAP-phase5-synth-sqli-001-53-501cc7f4b15b`, `approval_status=PENDING`. Final stage: `SKILL_UPDATE_PROPOSAL`. **Stopped before promotion.**
- DB counts after run: `hunt_feedback` 1 (synthetic; 2 after fallback probe), `omh_plan` 2, `maturation_record` 1, `maturation_ledger` 5, `promotion_request` 1, `skill_version_ledger` 0.
- Capability baseline: 415 before = 415 after.

**Fallback probe** (`OMH_UNAVAILABLE=1`, output in `phase5_fallback_probe.json`): probe reports OMH unreachable; plan `plan_source=fallback` with explicit reason; feedback + completion verification still pass all gates.

**Baseline hunt score:** `tools/hunt_score.py` exit 0 — **OVERALL 97.6 / 100** (network 96.9, web 98.1, 30/30 + 40/40 huntable), unchanged from `BASELINE.md`.

**Eval:** `pytest eval/test_hunt_history.py eval/test_eligibility.py eval/test_routing.py -q` → **84 passed**. (Pre-existing failures in `test_learning_hooks.py` / `test_migration_lock.py` collection error from the Phase 1 baseline are unchanged and out of scope.)

## 7. What was NOT done (explicit)

- No skill file was modified; no promotion was approved or versioned.
- No regression/adversarial/eligibility results are claimed for the synthetic record — it stops at proposal pending human approval.
- No held-out hunt was run; held-out metrics remain unmeasured (`null`) rather than estimated.
- Hermes Core and CONTROL law were not touched.
