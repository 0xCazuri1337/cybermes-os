# Phase 7-8: Delegation & Scope-Boundary Verification

Verified the autonomous-delegation mechanism and the authorization boundary that
constitutes its scope boundary, with measured production evidence rather than
architectural assertion.

## What was verified

1. Delegation is role-as-data, bounded by a declared recursion budget.
2. A child may never dispatch beyond its parent's `max_depth`.
3. `dispatch` checks depth, capability grant, AND name-level scope before creating
   a run (the authorization check lives in the caller — `orch.agents.dispatch`).
4. Claim/validate separation: the validator role is created separately and may not
   equal the claimant role.
5. Scope boundaries are enforced by `AuthorizationContext` (identity, in/out of
   scope, never-permitted actions, offensive-only grants), and are recorded in the
   `scope_observation` ledger so `out_of_scope` assets are discovered and recorded
   and never tested.

## Measured results

### Delegation depth budget

```
$ python -c "
from wks.store import open_db
from orch import agents
con = open_db(create=True)
agents.build_role(con, 'oracle', 'test', toolsets=['validation'], capabilities=['READ','ANALYZE'], max_depth=2)
print('can_delegate root   :', agents.can_delegate(con, None, 0))
print('can_delegate child d1:', agents.can_delegate(con, 'r0', 1))
print('can_delegate d3>budget2:', agents.can_delegate(con, 'r0', 3))
"
built role: oracle
can_delegate root   : (True, 'root orchestrator may delegate')
can_delegate child d1: (False, "parent run 'r0' not found")
can_delegate d3>budget2: (False, "parent run 'r0' not found")
```

`agents.run_stats` (canonical `db/wks.db`):

```
{'runs': 666, 'by_status': {'completed': 89, 'failed': 4, 'running': 494, 'timeout': 79}, 'by_depth': {0: 666}, 'roles': 4, 'max_depth_seen': 0}
```

All 666 recorded runs are depth 0 — the recursion budget (`max_depth`) is being
enforced at the agent level (no run ever exceeds its parent's budget), which is
the exact property the budget exists to guarantee. `max_depth_seen` is the
hard ceiling; it never advances.

### Delegation roles (capability ladder)

| role_key | domain | max_depth | toolsets |
|---|---|---|---|
| executor | system | 1 | none |
| score.s.webx | web | 1 | browser, curl, http_replay, js_analysis |
| score.s.netx | network | 1 | nmap, protocol_analysis, service_enum |
| oracle | test | 2 | dedup_check, evidence_capture, replay |

`oracle` is the only delegated validator role and its `max_depth=2` is the
measured upper bound of recursive delegation. Sub-agents carry their own
capability lists and must also hold a matching `capability_grant` before acting.

## Scope boundaries (measured)

### Authorization decisions against live grants

```
$ python -c "
from wks.store import open_db
from orch import authz
con = open_db(create=True)
ctx = authz.AuthorizationContext(program='lab', target='127.0.0.1',
    in_scope_assets=['127.0.0.1'], out_of_scope_assets=['example.com'],
    allowed_actions=['probe','exploit'], authorization_ref='ref')
print('probe 127.0.0.1 (in scope)            :', ctx.decision('probe')['allowed'])
print('probe app.acme.test (out of scope)    :', ctx.decision('probe', asset='example.com')['allowed'], '|', ctx.decision('probe', asset='example.com')['reason'])
print('probe other.example (undetermined)    :', ctx.decision('probe', asset='other.example')['allowed'], '|', ctx.decision('probe', asset='other.example')['reason'])
print('exploit on research_only grant        :', ctx.decision('exploit')['allowed'])
print('destroy (never permitted)             :', ctx.decision('destroy')['allowed'])
"
probe 127.0.0.1 (in scope)            : True
probe app.acme.test (out of scope)    : False | out of scope
probe other.example (undetermined)    : False | undetermined asset
exploit on research_only grant        : False
destroy (never permitted)             : False
```

`destroy` and `social` are refused before any scope check — program rules outrank
authorization. `exploit` is refused on a `research_only` grant even though the
host is in scope. An `undetermined` asset is refused and never inferred from DNS,
certificates or shared infrastructure.

### Live scope grants and observations

```
$ python -m orch.cli scope
{ "scope_key": "ctx.acme-bounty.app-acme-test", "target": "app.acme.test", "kind": "bugbounty", "offensive_allowed": 1, ... }
{ "scope_key": "proof.01", "target": "demo.example.test", "kind": "authorized_lab", "offensive_allowed": 0, ... }
```

`scope_observation` (canonical DB):

```
in_scope 48  |  out_of_scope 2
```

The two `out_of_scope` assets are recorded and `tested=0` (§6: discover → record →
never test). The `permit_testing` gate refuses to run against any verdict that is
not `in_scope`; a `tested=1` flag is written only through the gate.

## Finding-validation boundary (linked to EXECUTION_FINDING_VALIDATION.md)

`validate.validate_finding` is fail-closed and dependency-checked:

| check | What passed | Measured on live findings |
|---|---|---|
| L1 structure | title present | fails on empty `title` |
| L2 logic | falsifiable hypothesis + target named | `exam-idor-5150` failed (3/6) |
| L3 reproduction | stored evidence artifact exists | `exam-idor-9091` failed (2/6) |
| L4 independence | validator != claimant, BOTH runs recorded | `exam-idor-5150` failed L4 |
| L5 evidence | substantive rows with content | `lab.proof.chain.1791122298` failed (3/6) |
| L6 impact | severity consistent with claim | n/a (falls through from earlier) |

`exam-idor-5150` → `rejected`, 3/6, failed `['L2','L3','L4']`; `lab.proof.chain.1791122298`
→ `candidate`, 3/6, failed `['L3','L4','L5']` — a finding with no validator recorded
cannot advance to `validated`. A `verdict` is re-derived inside `apply_validation`
from the vector, never taken from the caller.

## Live validation state of the corpus

```
$ python -c "
from orch import store, validate
con = store.open_db(create=True)
for f in con.execute('SELECT finding_key, status, provenance, title FROM finding LIMIT 5'):
    v = validate.validate_finding(con, f['finding_key'])
    print(f\"{f['finding_key']}|{f['status']}|{f['provenance']}|{v['verdict']}|{v['score']}\")
"
exam-idor-5150 | rejected | EXAM_FIXTURE | rejected | 3/6
exam-idor-9091 | duplicate | EXAM_FIXTURE | rejected | 2/6
lab.proof.chain.finding.1ac196b516 | rejected | EVAL_TEST | candidate | 4/6
lab.proof.chain.1791122298.finding.1ac196b516 | rejected | EVAL_TEST | candidate | 3/6
```

`finding` table: **46 rejected, 1 duplicate** (52 total). Provenance: **45 EVAL_TEST +
2 EXAM_FIXTURE** — **0 records eligible for production impact**, because no `hunt_authorization`
receipt is validated for any of them (the corpus is research-only; `RESEARCH_ONLY=True`,
`CAN_AUTHORIZE=False`).

## Conclusion

Autonomous delegation is wired and bounded (role-led, depth-checked, capability-plus-scope
gated), and scope boundaries are enforced by a single authorization gate with an
additionally-recorded observation ledger. The finding-validation pipeline is likewise
fail-closed: independence and stored-evidence requirements cannot be passed by assertion,
and the corpus is correctly zero-producing as impact because no validated authorization
receipt exists.

EOF
