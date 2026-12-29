CYBERMES V3 — PRIORITIZED ENGINEERING BACKLOG
=============================================

P1 — Persistent checkpoints & crash recovery (lib/hunt_checkpoint.py created)
  Integrate CheckpointStore.save() at end of each hunt_loop.py stage; call
  CrashRecovery.resume_point() at hunt start to skip completed stages.

P2 — Bounded retries / tool-call budgets / time budgets
  Add attempt caps + deadline enforcement in lib/authz.py RateGovernor and
  lib/dag.py task execution.

P3 — Dead-end detection & duplicate hypothesis suppression
  Track tested dimensions per hypothesis in lib/hypothesis.py; skip already-
  tested parameter/endpoint combinations.

P4 — Independent evidence verifier (separate from hunter)
  New module with PASS/FAIL/ESCALATE verdicts; requires actual request/response
  evidence, not just HTTP 200.

P5 — Multi-agent specialization roles
  Recon Worker, Vulnerability Research Worker, Testing Worker, Evidence Analyst,
  Independent Validator, Lead Orchestrator — explicit scope/objective/budget.

P6 — Structured learning extraction (experience learning engine)
  Post-hunt extraction of successful/failed techniques, FP patterns, env
  constraints → lib/autonomous.py learning candidates.

P7 — Benchmark regression comparison (baseline vs improved)
  Measure detection rate, FP rate, evidence completeness, reproducibility,
  duplicate rate, scope enforcement, coverage, time-to-finding, tool efficiency,
  recovery reliability.

P8 — Context compaction
  Summarize long-running hunt state to bounded context before dependent stages.

Rollback instructions:
- Restore lib/skill_resolver.py from git/pre-change copy
- Restore db/v3_wks.db bug_class.skill_path from pre-change backup
- Remove lib/hunt_checkpoint.py