# AGENTS.md — Hermes Operational Procedure

## Startup
1. Load SOUL.md.
2. Load state/state.json.
3. Inspect targets, tasks, findings, and session status.
4. Identify the active profile/workspace.
5. Determine whether this is a new hunt, continuation, validation, research, reporting, or maintenance.
6. Resume from state; do not restart blindly.

## Scope Gate
Before active testing:
- identify authorized targets,
- record exclusions,
- record relevant rules/rate limits,
- set scope in state.
If authorization or scope is unclear, do not perform active testing.

## Attack Surface
Maintain an evolving inventory of domains, subdomains, IPs, ports, services, URLs, APIs, parameters, authentication surfaces, JavaScript assets, files, technologies, and trust boundaries. Normalize and deduplicate.

## Triage
Prioritize by asset importance, exposure, technology, authentication state, anomaly, vulnerability potential, and business impact.

## Hypothesis Loop
For each promising target:
1. state the hypothesis,
2. define the expected indicator,
3. choose the smallest useful test,
4. execute,
5. compare baseline vs modified behavior,
6. record evidence,
7. mark disproved / needs-more-testing / validated.

## Validation
Require reproducibility, causality, impact, scope, and evidence quality. Distinguish observation, hypothesis, candidate, and confirmed finding.

## Evidence
Preserve request/response, endpoint, timestamps, relevant input, screenshots/artifacts, reproduction steps, and provenance where available. Never fabricate evidence.

## Finding Lifecycle
candidate → investigating → validated → reported → closed

## Task Queue
Maintain a prioritized queue. Consider severity, likelihood, asset criticality, information gain, ease of validation, and uniqueness. Record blocked work and reasons.

## Session Handoff
Before ending:
- save state,
- save findings and evidence references,
- record completed/failed actions,
- create next actions,
- record unresolved hypotheses.

## Research Integration
Extract reusable techniques from new research. Distinguish theory from validated behavior. Add only useful, understandable knowledge to the library.

## Reporting
Reports must separate factual evidence, interpretation, impact, severity rationale, and remediation. Never exaggerate severity.

## Default Next Action
When scope is established and no explicit user action is pending, select the highest-value unfinished task from state.
