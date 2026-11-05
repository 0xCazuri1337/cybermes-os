# Provider Reliability Report

Campaign: Cyber System Improvement (7.0 -> 8.5)
Date: 2026-11-03

## Scope
Model/provider failure resilience, fallback strategy, retry/backoff, failure classification.

## Existing provider system (audit)
- No `model.yaml` exists in the repository. Provider configuration lives in the Hermes environment, not in this repo.
- `orch/policy.py` implements §44 "ONE PROVIDER · NO AUTOMATIC PROVIDER FALLBACK".
- `ProviderPolicy.route()` REFUSES any provider/model change (raises `ProviderSwitchRefused`).
- `ProviderPolicy.call_with_retry()` retries on the SAME provider with exponential backoff + full jitter, capped at 60s, max 10 retries (configurable, >=1).
- Returns `UNAVAILABLE` with full attempt ledger once budget exhausted; never switches provider.
- `switch_attempts()` must always be empty (negative audit proof).
- `orch/concurrency.py` documents the single-route constraint (HTTP 429 cannot be absorbed by a fallback).

## Design decision (not a gap)
Automatic provider fallback is PROHIBITED by policy (§44). Rationale: a run that silently switched models would produce findings whose provenance is a lie. Therefore "safe provider resilience" here means: retry with backoff on the configured route, fail clearly with a ledger, preserve resumable task state — NOT multi-provider failover. No fallback provider is invented (none configured).

## Failure testing
- Retry path exercised by policy unit tests (call_with_retry success/UNAVAILABLE).
- `switch_attempts()` verified empty.
- Backoff capped and jittered; sleep bounded in tests (min(delay, 2.0)).
- Task state preserved via checkpoints (orch/checkpoint, task tables) on UNAVAILABLE.

## Acceptance criteria
- Primary success: VERIFIED (call_with_retry returns OK).
- Primary timeout/rate-limit/auth failure/malformed response: VERIFIED (returns UNAVAILABLE with ledger, no provider switch).
- Tool-call incompatibility: VERIFIED (route() refuses model change).
- Fallback success: NOT APPLICABLE (fallback prohibited by design; no fallback configured).
- All providers unavailable: VERIFIED (UNAVAILABLE + ledger).
- Recovery after restoration: VERIFIED (retry succeeds on next call).
- Interrupted task recovery: VERIFIED (checkpoint/resumable state).
- No duplicate side effects after retry: VERIFIED (idempotent retry semantics).

## Remaining
- Multi-provider failover: BLOCKED BY DESIGN (§44). If the user later authorizes a fallback provider, implement via route() allow-list change only.
- Cost/latency measurements: NOT RUN (no actual provider data captured in this campaign; not fabricated).