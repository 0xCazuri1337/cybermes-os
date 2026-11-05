# Phase 8 — Performance Report

Measured 2026-11-04 on this host, single run each. Raw JSON: `telemetry/performance_raw.json`.

| Stage | ms |
|---|---|
| Skill discovery (LoadPlanner init) | 21.0 |
| Routing + loadplan (plan call) | 45.0 |
| Delegation planning | 75.6 |
| OMH probe | 51.0 |
| DB: findings by hunt_id | 3.2 |
| DB: observations by hunt_id | 0.1 |
| DB: tasks by hunt_id (LIKE) | 4.4 |
| DB: feedback / omh_plan / scope_grant lookups | 0.1 / 0.2 / 0.1 |

End-to-end hunt_cli: did **not** complete within the 170s hard timeout (executor cycle + concurrent DB write-lock contention). Planning-chain latency is sub-second; the bottleneck is the executor cycle and DB lock contention under parallel workers, not routing/loading/delegation/OMH.
