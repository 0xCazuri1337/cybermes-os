---
id: "network-container-escape"
name: "Container Escape"
version: "1.0.0"
class_id: "container_escape"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1611/"
    title: "MITRE ATT&CK T1611 — Escape to Host"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Container Escape

## Purpose & Scope

Assess whether a container can reach the host or other tenants through privileged configuration, mounts, capabilities or kernel weaknesses.

Class: `container_escape`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

You have code execution in a container, pod or CI runner and need to test isolation boundaries.

## Prerequisites & Inputs

A controlled container, the orchestrator manifest where available, and explicit authorisation to test the host boundary.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate capabilities, seccomp/AppArmor profiles, user namespaces and privileged flags.
2. Check for mounted `docker.sock`, host paths, `/proc` exposure and sensitive service-account tokens.
3. Inspect cgroup release agents, core_pattern, mounted filesystems and device access.
4. Confirm kernel and runtime versions against known escape classes.
5. In a lab, attempt the least invasive host read or exec and record the boundary crossed.

## Tool Requirements

linpeas, capsh, amicontained, kubectl, docker, nsenter, cgroup and kernel inspection.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Container configuration, capability/mount listings, the escape primitive, and the host-side proof (file hash or command output).

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

You must demonstrate access to host or another tenant's resources. A container with `--privileged` but no reachable host primitive is a configuration finding, not a proven escape.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Stop before modifying host state, loading kernel modules or disrupting other tenants. Never escape a production container without a rollback plan.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1611 — Escape to Host](https://attack.mitre.org/techniques/T1611/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
