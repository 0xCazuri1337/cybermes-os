# Independent gate final review #2 — 2026-11-27 (fourth pass)

**Verdict: CLEAN.** No HIGH finding remains open. The previously open F6 residual is closed: the exact fabricated-proof-dict probe now yields `label=asserted` and carries the literal `NOT independently verified`. All other findings remain CLOSED on re-check. This verdict is based on locally reproduced probes and regression runs, not on the parent's reported sweep.

Environment: `WKS_ROOT=C:/Users/Administrator/.hermes/cyber`, `python3 -B` / `PYTHONDONTWRITEBYTECODE=1`, bounded timeouts. No source, test, schema, DB, CONTROL, generated skill, AGENTS.md or fingerprint edit; no git operation; no project file written. Probes were in-memory (`sqlite3(":memory:")`, mocked I/O) or read-only source inspection. The only file written in this pass is this report.

## Exact F6 variant probe (the previously open residual)

Probe shape: approved row with `verification_tier="owned_canary"`, `verdict="poc_verified"`, runnable command, well-formed evidence ref `evidence:1`, and a **caller-fabricated proof dict** containing tier/verdict/`ok=True`/`independent=True`/two placeholder baselines/two placeholder receipts but **no binding digest**. This is the exact variant that previously returned `label=verified` and hid the not-verified label.

Observed on the current tree:

- `reportgen.verification_status(row)` → `label=asserted`, and the note contains the literal `NOT independently verified` (`F6 label asserted literal_in_note True`).
- `render_markdown([row])` with no proof at all → literal present (`F6r` regression case).
- Positive control: a real record from `proof.bind_proof(...)` passed through `proof.seal_for_report(bound, baselines=..., receipts=...)` → `bound_record_verifies=True`, `label=verified`. The gate is not simply failing closed.
- Negative control: the same sealed record with `verdict` tampered → `bound_record_verifies=False`, `label=asserted`.

File:line evidence: `orch/proof.py:245-269` (`bound_record_verifies` recomputes the digest over every field except `binding` and checks tier, claimant identity, claim hash/nonce, baseline signatures); `orch/proof.py:272-290` (`seal_for_report` re-seals after attaching baselines/receipts/verdict/ok/independent); `orch/reportgen.py:41-58` (`_proof_verifies` now calls `_proof.bound_record_verifies(record)` in addition to the structural checks); `orch/reportgen.py:88-99` (unbound record → asserted with literal label).

Regression witness: `eval.test_report_blocker` — `[PASS] a fabricated unbound proof dict stays asserted`, suite `ALL PASS`.

## Spot-checks: F1, F2, F3 remain CLOSED

| # | Exact probe | Observed |
|---|-------------|----------|
| F1 | `ActiveHuntExecutor(con, permitting ctx, hunt_id)` with no engagement package, `socket.getaddrinfo` mocked; `_recon_dns(["https://target.example"])` | `resolved=False, outcome=refused` — DNS target contact still blocked (`orch/hunt_exec.py:591-621,1546-1558`). `eval.test_packet_gate`: DNS/no-socket/no-tool-call checks pass, 20 checks. |
| F2 | `agents._completion_attestation` with mocked attestation file containing arbitrary `sha256: deadbeef`, `brief=None` | `ok=False, code=attestation_unverifiable` (`orch/agents.py:292-322`). |
| F3 | Caller-fabricated *complete* tuple with `fenced=True`, two signatures, control query, independent claimant, `bound=None` | `verdict=replay_differential`, `reasons=["poc_verified requires a trusted bound proof record"]` (`orch/proof.py:259-300`). Positive control with a real `bind_proof` record still reaches `poc_verified`. `eval.test_proof_trust`: "[PASS] F3 residual: a caller-fabricated unbound tuple cannot reach poc_verified", 18 checks. |

## Spot-checks: F4, F5, F7–F11 remain CLOSED

| # | Probe / evidence | Observed |
|---|------------------|----------|
| F4 | Token-only stub fixture for the coverage scorer; canonical scorer | `eval.test_coverage_score`: stub fails at least 8 of 24 checks, below half of max, 33 checks pass; `eval.coverage_score` → `TOTAL 800/800 = 1.00000`, exit 0. |
| F5 | `reportgen.render_json([{"approved":True,"needs_follow_up":True}])`; campaign with two follow-ups, publish only s1 | `ReportBlockedError`; campaign `allowed=False, unpublished=['s2']`. `eval.test_report_blocker` ALL PASS; `eval.test_campaign_e2e` 38 checks. |
| F7 | `reportgate7.evaluate` v2 with seven answers only / bare Q8 / substantiated Q8 | `False / False / True`. |
| F8 | Rebind a fenced lease token after `fence()` | `ReceiptError` (insert-only bound attempt with nonce). |
| F9 | `gate_guard.verify` on an empty fingerprint DB; `baseline(reason="x")` | `ok=False, unrecorded=6`; `ValueError`. `eval.test_trust_fixes` 19 checks. |
| F10 | `brief.verify_completion` with only the brief-copied hash in a mocked attestation | `accepted=False, code=skill_provenance_unverified`. |
| F11 | `verify_artifacts.verify_report` with `"x"` / `"y"` stub fields | `ok=False`, 2 errors; `eval.test_verify_artifacts` ALL PASS. |

Fixture spot-check: `eval/test_reportgen.py` F3 and `eval/test_campaign_e2e.py` `main_row` now carry bound+sealed proof records; both suites pass.

## Regression runs observed locally

- `eval.test_report_blocker` exit 0 — `ALL PASS`, including the new fabricated-proof regression.
- `eval.test_reportgen` exit 0 — `REPORTGEN: ALL 19 CHECKS PASS`.
- `eval.test_campaign_e2e` exit 0 — `CAMPAIGN E2E: ALL 38 CHECKS PASS`.
- `eval.test_proof_trust` exit 0 — `PROOF TRUST: ALL 18 CHECKS PASS`.
- `eval.test_proof_tiers` exit 0 — `PROOF TIERS: ALL 32 CHECKS PASS`.
- `eval.test_coverage_score` exit 0 — `COVERAGE SCORE: ALL 33 CHECKS PASS`.
- `eval.test_verify_artifacts` exit 0 — `ALL PASS`.
- `python3 -B -m eval.coverage_score` exit 0 — `TOTAL 800/800`.

Parent's 42-suite sweep, `wks.cli selftest`, `orch.cli audit` and CI results were not used as evidence for this verdict.

## Not checked

- Real network egress: DNS was mocked and HTTP refused; no socket to a live target was opened.
- Production producer of bound proof records: no non-test caller of `proof.bind_proof` / `proof.evaluate` exists in `orch/`, so the upstream chain that supplies sealed records could not be exercised end to end.
- Full 42-suite sweep, `wks.cli selftest`, `orch.cli audit`, CI/merge evidence: not run here; only the eight named suites and the scorer were re-run.
- Cryptographic authenticity of the `gate_guard` approval token and of fixture proof records against an external registry: format/integrity logic was observed, external issuance was not.
- Concurrency of receipt binding, campaign leasing and DNS gating under parallel ticks: all probes were sequential.

**Bottom line:** F6's last open HIGH is closed with both a negative witness (fabricated unbound dict → asserted) and a positive control (sealed bound record → verified). F1–F5 and F7–F11 were re-probed and remain closed. No HIGH finding is open, so the verdict is CLEAN.
