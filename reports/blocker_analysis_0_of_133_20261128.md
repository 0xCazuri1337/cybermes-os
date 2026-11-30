# Why 0 of 133 findings were approved/rendered — blocker analysis (2026-11-28)

Status: INVESTIGATED. This report is read-only evidence; no finding was
approved, promoted or rendered by hand.

## Question

The W8 closing gate recorded that `PORTFOLIO` was generated from 133 finding
rows and that **0 were approved**, so the rendered portfolio honestly reported
zero verified and zero asserted findings. Is that a data-state fact, or a
blocker in the pipeline?

## Measured facts (canonical db/wks.db, read-only)

| Measure | Observed |
|---|---|
| `finding` rows | 133 |
| Statuses | duplicate 62, rejected 46, validated 18, validating 5, candidate 2 |
| Provenance | EVAL_TEST 80, PRODUCTION_HUNT 51, EXAM_FIXTURE 2 |
| PRODUCTION_HUNT x status | validated 18, duplicate 32, candidate 1 |
| Columns on `finding` | id, finding_key, title, target, asset, endpoint, class_id, hypothesis, severity, status, validation_json, dedup_group, canonical_id, validator_run, report_path, created_at, updated_at, confidence, priority, provenance, hunt_id |
| `approved` column | **absent** |
| `verification_tier` / `verdict` columns | **absent** |
| `proof` table | **absent** |
| `evidence` rows with sha256 | 246 / 246 |
| Rows satisfying `reportgen.is_approved` | **0** |

## The gate that decides approval

`orch/reportgen.py:120-128`:

```python
def is_approved(row):
    if "approved" in row:
        return row["approved"] is True or (str ... in ("true", "approved"))
    return str(row.get("status", "")).strip().lower() == "approved"
```

`render_json` selects only `select_approved(findings)`, and `emit` writes only
those rows. A DB `finding` with `status="validated"` does **not** satisfy
this predicate — the accepted status literal is `"approved"`, which is not a
value the `finding.status` vocabulary produces.

## The actual blocker

**There is no production bridge from a canonical `finding` row to the report
row shape the renderer accepts.** Four independent gaps compose:

1. No approval field: the schema has no `approved` column and never emits
   `status="approved"`.
2. No verification fields: `verification_status()` reads
   `verification_tier`/`verdict`, neither of which exists on `finding`.
3. No proof store: `reportgen._proof_verifies()` requires a bound proof record
   (`proof.bind_proof` + `seal_for_report`). There is no `proof` table and the
   independent gate review observed no non-test production caller of
   `proof.bind_proof`/`proof.evaluate` anywhere in `orch/`.
4. No caller: the only modules importing `reportgen` and writing `approved`
   rows are `eval/coverage_score.py`, `eval/test_campaign_e2e.py`,
   `eval/test_reportgen.py` and `eval/test_report_blocker.py` — all fixtures.

`reportgen` is therefore a correctly fail-closed gate with no producer. The
0/133 result is a **pipeline defect**, not merely a neutral data state: 18
PRODUCTION_HUNT/validated rows are a candidate pool that the report layer
cannot see.

## Why this was not simply "approve the 18"

Marking those 18 rows approved would manufacture exactly the result the
verification gate exists to prevent. They have no bound proof record, no
verification tier, and 32 sibling PRODUCTION_HUNT rows were deduplicated.
The honest outcome is 0 rendered until a producer supplies evidence-backed
approval. The new loopback fixture proves the renderer works when a properly
shaped, explicitly approved row *is* supplied (`eval/test_e2e_idor_fixture.py`,
22/22 checks): 1 of 2 fixture findings rendered, the other refused, and the
rendered one labelled `NOT independently verified`.

## Required fix (not applied in this lane)

A production `orch/report_bridge.py` that converts a `finding` row into a
report row only when all of these hold:

- provenance in `{PRODUCTION_HUNT, MANUAL_ENTRY}` (EVAL_TEST/EXAM_FIXTURE
  excluded);
- status in `{validated, approved}` and no `needs_follow_up`;
- a resolvable `evidence:<id>@<sha256>` reference with a stored sha256;
- a bound, sealed proof record that passes `bound_record_verifies`.

With today's data that bridge would still return 0 approved rows — correctly,
and for a reason that can be named in code instead of inferred from a report.
Applying it is gated on the still-running baseline/remediation lanes, which
own `wks/schema.sql`, `wks/store.py` and the finding schema.
