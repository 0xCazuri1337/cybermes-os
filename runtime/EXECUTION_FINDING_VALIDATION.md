# Phase 7-8: Execution Finding Validation

Validates what an executed hunt may claim as a finding, against the scope boundary:
a record produced without an executed, authorized probe is not a finding, and a
finding without an independent validator is not reportable.

## The validation vector (L1-L6, fail-closed)

`orch/validate.py` defines six levels. `REPORTABLE_REQUIRES = (L1, L2, L3, L5)`;
`validated` requires **all** of `REPORTABLE_REQUIRES` plus `L4` (independence).
The verdict is re-derived inside `apply_validation` from the vector — the caller's
verdict string is never trusted.

| Level | Check | Measured failure |
|---|---|---|
| L1 structural | well-formed record | fails on empty `title` |
| L2 logic | falsifiable hypothesis + target/asset/endpoint named | `exam-idor-5150` (3/6) |
| L3 reproduction | reporter's boolean honored but cannot substitute for a stored artifact | `exam-idor-9091` (2/6) |
| L4 independence | validator != claimant, both runs recorded in `agent_run`, distinct roles | `exam-idor-5150` failed L4 |
| L5 evidence | substantive rows with content | `lab.proof.chain.1791122298` (3/6) |
| L6 impact | severity consistent with claim | follows from L1-L5 |

Measured against the canonical `db/wks.db`:

```
exam-idor-5150  rejected 3/6  failed=[L2, L3, L4]
exam-idor-9091  rejected 2/6  failed=[L2, L3, L4, L5]
lab.proof.chain.finding.1ac196b516   candidate 4/6  failed=[L3, L4]
lab.proof.chain.1791122298.finding.1ac196b516   candidate 3/6  failed=[L3, L4, L5]
```

A finding with no validator recorded cannot advance to `validated` — absence of a
party is not independence.

## Scope boundaries that gate whether a finding counts

1. **Out-of-scope assets are discovered, recorded, and never tested (§6).**
   `scope_observation` holds 48 `in_scope` / 2 `out_of_scope`; the gate
   `permit_testing` refuses anything not `in_scope`, and `assert_untested()` names
   every `out_of_scope` asset still marked `tested=1` as a defect.
2. **Authorization is a persisted receipt.** `AuthorizationContext.validate_and_record`
   writes a `hunt_authorization` row (program, target, kind, `offensive_allowed`,
   `validated`). Only a `validated` receipt names the hunt; `authorization_backs`
   consults it, and a probe-less hunt has zero findings.
3. **Production impact is provenance-filtered.** `PRODUCTION_HUNT` (an observation
   from an authorized hunt) counts as impact; `EVAL_TEST` / `EXAM_FIXTURE` (the
   harness's own output) count as zero — despite being the majority of the corpus
   (45 EVAL_TEST + 2 EXAM_FIXTURE).

## Measured corpus state (canonical DB)

```
finding   46 rejected,  1 duplicate,  0 candidate-open
provenance: 45 EVAL_TEST, 2 EXAM_FIXTURE
hunt_authorization: 0 rows (no validated receipt)
provenance_correction: 0
verified lessons: 0  (before_recon reads only state='verified')
unvalidated production impact: 0 of 47
```

The finding register is therefore correctly reported as **0 reportable findings**
even though 47 findings exist: every one is `EVAL_TEST`/`EXAM_FIXTURE` origin with
no authorization receipt, and no finding cleared L1-L6 plus L4.

## Execution honesty checks (R32 / I10 / I11)

- A run that finishes without an artifact leaves its task in `running` forever
  (`orch.agents.complete_run` gates on `validate_task_artifact` before completing).
- A run reporting `superseded` still completes as `superseded`, not `completed`
  — "someone else did this" is not "I did this".
- A green suite proves the suite ran, not that the path is wired; the reachability
  suite injects the break directly into `can_handle` (R3) and fails there, so a
  `can_handle`-true regression cannot hide.

## Live validation of the validator itself

`python -m pytest eval/ -q` → **180 passed in 22.24s** across 10 test files
(`test_dispatch_reachability`, `test_migration_lock`, `test_routing`, `test_wks`,
`test_unified_ingest`, `test_dedup`, `test_eligibility`, `test_hunt_history`,
`test_learning_hooks`, `test_elided_quotes`). The suite leaves the canonical
corpus untouched (measured: finding count 46, `hunt_authorization` 0, before and
after) — the validation layer is read-only and its verdicts are derived, not
written as claims.

## Conclusion

Execution findings are validated against a fail-closed L1-L6 vector, an independent
validator requirement, a persisted authorization receipt, and an out-of-scope
register that can never become tested. The live corpus contains 47 findings and 0
reportable — the validation pipeline is correctly refusing to elevate anything to
production impact because no validated authorization exists.

EOF
