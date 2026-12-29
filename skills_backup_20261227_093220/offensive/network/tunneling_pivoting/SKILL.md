---
id: "network-tunneling-pivoting"
name: "Tunneling and Pivoting"
version: "1.0.0"
class_id: "tunneling_pivoting"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1090/"
    title: "MITRE ATT&CK T1090 — Proxy"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Tunneling and Pivoting

## Purpose & Scope

Create controlled tunnels and proxies to reach in-scope networks from a foothold, then remove them cleanly.

Class: `tunneling_pivoting`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A foothold can reach an internal network that the tester cannot reach directly.

## Prerequisites & Inputs

A foothold host, egress constraints, and the authorised internal destinations.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Test egress protocols and ports from the foothold.
2. Choose the simplest tunnel that supports the required protocols.
3. Establish the tunnel and verify routing to one authorised destination.
4. Proxy the assessment tools through the tunnel and record latency/limits.
5. Remove the tunnel and any uploaded binaries, then verify cleanup.

## Tool Requirements

SSH, chisel, ligolo-ng, socat, proxychains, netcat.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Tunnel configuration, route/proxy proof, destination responses and cleanup confirmation.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

A tool must reach an internal destination through the tunnel. A listening port without end-to-end reachability is not a pivot.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not open persistent backdoors. Stop if tunnelling would bypass a monitored boundary or violate scope.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1090 — Proxy](https://attack.mitre.org/techniques/T1090/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
