# Hunt Yield Validation Report

Campaign: Cyber System Improvement (7.0 -> 8.5)
Date: 2026-11-03

## Scope
Validate hunting yield across 3+ diverse authorized targets (end-to-end: authorization -> scope -> recon -> probe -> signals -> class -> candidate finding -> SHA256 evidence -> validation -> hunt history -> knowledge candidate).

## Authorization state (db/wks.db)
- scope_grant rows: 147.
- Authorized lab targets present: demo.example.test, 127.0.0.1 (authorized_lab, USER-GRANTED).
- Test host: app.acme.test (bugbounty, hackerone.com/acme).
- hunt_authorization rows: 0.
- hunt rows: 137 (historical).

## Live service availability (checked 2026-11-03)
- http://127.0.0.1/ : no response (000).
- http://demo.example.test/ : no response (000).
- http://app.acme.test/ : no response (000).
- No live vulnerable application reachable on authorized targets. Listening ports are OS/Hermes infrastructure, not hunt targets.

## Status: BLOCKED (authorization/availability gap)
Per campaign rules, explicit authorization is mandatory for external target testing, and fewer than 3 diverse authorized targets are available as live services. Therefore:
- No unauthorized testing performed.
- No vulnerability claimed.
- No successful hunt fabricated.

## What IS verified (from prior proven run)
- Hunt yield was fixed (4 defects) and proven live on one target: target -> probed -> signals -> class -> candidate finding with SHA256 evidence -> out-of-scope refused + ledgered. (Recorded in memory, 2026-10-04.)
- Out-of-scope refusal + ledgering: VERIFIED.
- Authorization boundary enforcement (orch/authz.py, scope_grant): code present and exercised by runtime_contract tests.

## Authorization gap (exact)
To reach 8.5, the following are required:
1. Three diverse live authorized targets (differing in architecture, framework, auth model, API surface, vuln class, authorization model).
2. At least one controlled local vulnerable app (e.g., DVWA/Juice Shop/WebGoat) running and registered as authorized_lab.
3. Valid bug-bounty program authorization for an external target (or a second lab app) to provide diversity.

## Reproducible test plan (ready to execute once targets authorized)
For each authorized target, run:
  python -m orch.hunt_cli --base-url http://<host>:<port>/<path> --authorization-ref <ref>
Capture per target: targets tested, classes exercised, authorized probes, signals, validated findings, false positives, duplicates, reproducibility, evidence completeness, out-of-scope refusals, authorization violations, completion status.
Separate "successful operational integration" from "successful vulnerability discovery" from "independently confirmed finding".

## Classification
- Hunt yield (single target): PARTIALLY VERIFIED.
- Hunt yield (3+ diverse targets): BLOCKED (authorization/availability gap).