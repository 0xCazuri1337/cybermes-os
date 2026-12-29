---
id: "network-segmentation-analysis"
name: "Network Segmentation Analysis"
version: "1.0.0"
class_id: "segmentation_analysis"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1590/"
    title: "MITRE ATT&CK T1590 — Gather Victim Network Information"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Network Segmentation Analysis

## Purpose & Scope

Test whether network zones are actually isolated, and find paths that violate the intended segmentation policy.

Class: `segmentation_analysis`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A foothold sits in one zone and the engagement defines other zones or sensitive assets.

## Prerequisites & Inputs

The intended segmentation policy, authorised source and destination ranges, and a foothold.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Document the intended policy and the current host's routes/interfaces.
2. Test allowed and denied flows with low-volume TCP/UDP probes.
3. Check DNS, metadata services, management planes and shared storage across zones.
4. Establish a pivot only if the policy claims the path should be blocked.
5. Record the exact flow that violates the policy and the evidence of reachability.

## Tool Requirements

nmap, traceroute, proxychains, chisel, ligolo, netcat, DNS tools.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Policy reference, source/destination pairs, probe results and timestamps.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Reach a destination the policy says should be blocked, with a confirmed service response. A routing table entry alone is not proof.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not scan entire ranges blindly. Stop if segmentation testing could disrupt OT/ICS or production traffic.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1590 — Gather Victim Network Information](https://attack.mitre.org/techniques/T1590/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
