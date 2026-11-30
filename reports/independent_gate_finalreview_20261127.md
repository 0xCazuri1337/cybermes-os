# Independent gate final review — 2026-11-27 (third pass)

**Verdict: NOT CLEAN.** All four requested residual probes were re-run exactly; F1, F2 and F3 are CLOSED. F6's *exact* probe is CLOSED, but the same label-hiding failure is still reachable with one additional caller-supplied field: a fabricated proof dict with two placeholder baselines and two placeholder receipts earns `verified` without any bound proof record. That is one HIGH PARTIAL finding, so the verdict cannot be CLEAN.

Environment: `WKS_ROOT=C:/Users/Administrator/.hermes/cyber`, `python3 -B` / `PYTHONDONTWRITEBYTECODE=1`, bounded timeouts. No source, test, schema, DB, CONTROL, generated skill, AGENTS.md or fingerprint edit; no git operation; no project file written. Probes were in-memory (`sqlite3(":memory:")`, mocked I/O) or read-only source inspection.

## Exact residual probes (re-run against the current tree)

| # | Class | File:line evidence (current tree) | Observed behavior | Regression witness |
|---|-------|-----------------------------------|-------------------|--------------------|
| F1 | **CLOSED** | `orch/hunt_exec.py:591-621` (`_engagement_for`), called before DNS at `:1546-1558` and before HTTP at `:704-720`. | Exact probe: executor with no engagement package, `ctx.decision` permitting, `socket.getaddrinfo` patched → `_recon_dns(["https://target.example"])` returned `resolved=False, outcome=refused, reason="engagement required before any packet: no engagement.json, no packet"`, `ok=False`. Previously it returned `resolved=True`. | `eval.test_packet_gate` exit 0, "PACKET GATE: ALL 20 CHECKS PASS", including "F1 residual: no engagement refuses DNS target contact" and "no socket.getaddrinfo call without engagement". |
| F2 | **CLOSED** | `orch/agents.py:292-322` — `brief is None` now returns `attestation_unverifiable` before the embedded/file branches. | Exact probe: `os.path.isfile`/`open` mocked to supply `sha256: deadbeef`, `brief=None` → `_completion_attestation` returned `ok=False, code=attestation_unverifiable, reason="no brief supplied to hash-match; a completion attestation is unverifiable without the brief that named the skill"`. Previously `ok=True`. | `eval.test_packet_gate` exit 0. |
| F3 | **CLOSED** | `orch/proof.py:259-300` — `bound is None` refuses elevation; `:227-241` verifies the bound digest. | Exact probe: caller-fabricated *complete* tuple (`fenced=True`, two distinct signatures, `control_query`, independent claimant), `bound=None` → `verdict=replay_differential, trusted=False, reasons=["poc_verified requires a trusted bound proof record"]`. Previously `poc_verified`. Positive control: a record from `proof.bind_proof` → `poc_verified, trusted=True`; a tampered bound tier → `replay_differential` with the integrity reason. | `eval.test_proof_trust` exit 0, "PROOF TRUST: ALL 18 CHECKS PASS". |
| F6 | **PARTIAL** | Fix: `orch/reportgen.py:88-99` requires `_proof_verifies(record)`; `:41-58` checks tier/verdict/`ok`/`independent` and only `len(baselines)>=2`, `len(receipts)>=2`. Residual: no bound-digest check in `_proof_verifies`. | Exact probe: approved row with `verification_tier=owned_canary`, `verdict=poc_verified`, runnable command and well-formed evidence ref `evidence:1`, **no proof** → `label=asserted`, note carries the literal `NOT independently verified`; `render_markdown` includes it. **Variant still open:** add `proof={"verification_tier":"owned_canary","verdict":"poc_verified","ok":True,"independent":True,"baselines":[{"fenced":True},{"fenced":True}],"receipts":["r1","r2"]}` → `verification_status` returns `label=verified` with no bound record; `verify_report` on the same command/ref with evidence row 1 present returns `ok=True`, so `emit` would publish the verified label. | `eval.test_report_blocker` exit 0 for the exact no-proof probe; it does not cover a fabricated proof dict. |

## Spot-checks: previously closed findings remain closed

| # | Observed check (current tree) | Result |
|---|-------------------------------|--------|
| F4 | `eval.test_coverage_score` stub fixture (token-only source, empty artifacts) still fails ≥8 checks and scores below half; canonical `python3 -B -m eval.coverage_score` | exit 0, `COVERAGE SCORE: ALL 33 CHECKS PASS`; scorer `TOTAL 800/800 = 1.00000`, exit 0 |
| F5 | `reportgen.render_json([{"approved":True,"needs_follow_up":True}])` → `ReportBlockedError`; campaign with two follow-ups, `publish_gap("s1")` only | refused; campaign `allowed=False, unpublished=['s2']`; `eval.test_report_blocker`, `eval.test_campaign_e2e` exit 0 |
| F7 | `reportgate7.evaluate` with seven answers, bare Q8, substantiated Q8 under v2 | `False / False / True`; `eval.test_report_blocker` exit 0 |
| F8 | Rebind a fenced lease token after `fence()` | `ReceiptError`; `eval.test_proof_trust` exit 0 |
| F9 | `gate_guard.verify` on empty fingerprint DB; `baseline(reason="x")` | `ok=False, unrecorded=6`; `ValueError`; `eval.test_trust_fixes` exit 0, "ALL 19 CHECKS PASS" |
| F10 | `brief.verify_completion` with only the brief-copied hash in a mocked attestation | `accepted=False, code=skill_provenance_unverified`; `eval.test_trust_fixes` exit 0 |
| F11 | `verify_artifacts.verify_report` with `"x"` / `"y"` stub fields | `ok=False`, 2 errors; `eval.test_verify_artifacts` exit 0 |

Fixture spot-check: `eval/test_reportgen.py:81-92` (F3) and `eval/test_campaign_e2e.py:485-501` (`main_row`) now attach proof records with baselines and receipts; both suites exit 0 (`REPORTGEN: ALL 19 CHECKS PASS`, `CAMPAIGN E2E: ALL 38 CHECKS PASS`).

## Regression suite evidence

- `eval.test_packet_gate` exit 0 — 20 checks.
- `eval.test_proof_trust` exit 0 — 18 checks.
- `eval.test_report_blocker` exit 0 — `ALL PASS`.
- `eval.test_reportgen` exit 0 — 19 checks.
- `eval.test_campaign_e2e` exit 0 — 38 checks.
- `eval.test_trust_fixes` exit 0 — 19 checks.
- `eval.test_coverage_score` exit 0 — 33 checks.
- `eval.test_verify_artifacts` exit 0 — `ALL PASS`.
- `python3 -B -m eval.coverage_score` exit 0 — `TOTAL 800/800`.

Parent's sweep (42 suites, selftest, audit) was not relied on as the verdict; the results above are local re-runs.

## Required change for F6

`reportgen._proof_verifies` must validate the bound record's integrity (e.g. resolve `proof._read_bound` / `binding` digest against the attached tier, baselines, receipts, claimant and control query) rather than accepting any dict with two baseline entries and two receipt entries. Until then a caller-controlled proof dict can manufacture an "Independently verified via owned_canary (poc_verified)" label for a finding that has no bound proof.

## Not checked

- Real network egress: DNS was mocked and HTTP was refused; no socket to a live target was opened.
- Authenticity of `proof.bind_proof` as a trust boundary in production: no non-test caller of `bind_proof` or `proof.evaluate` exists in `orch/`, so the producer that supplies bound records could not be exercised.
- Full 42-suite sweep, `wks.cli selftest`, `orch.cli audit`, and CI/merge evidence: not run here; only the eight named suites and the scorer were re-run.
- Cryptographic authenticity of the `gate_guard` approval token: only format validation was observed.
- Concurrency of receipt binding, campaign leasing and DNS gating under parallel ticks: all probes were sequential.
- Whether upstream ledger code guarantees attached proof records are genuinely bound: fixtures were inspected, but no production report-assembly caller was found.

**Bottom line:** the two new lanes closed F1, F2, F3 and the exact F6 residual. One HIGH PARTIAL remains: the verified label still accepts a fabricated, unbound proof record, so the report can continue to hide `NOT independently verified` from a caller-controlled finding row.
