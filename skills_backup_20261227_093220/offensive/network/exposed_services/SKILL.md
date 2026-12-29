---
id: "network-exposed-services"
name: "Exposed Internal Services"
version: "1.0.0"
class_id: "exposed_services"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1046/"
    title: "MITRE ATT&CK T1046 — Network Service Discovery"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://nmap.org/book/"
    title: "Nmap Network Scanning"
    type: "spec"
---

# Skill: Exposed Internal Services

## Purpose & Scope

Find services that should be internal but are reachable from the tested network, and determine whether they grant unauthenticated access.

Class: `exposed_services`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A perimeter scan shows databases, caches, message brokers, admin panels or orchestration APIs.

## Prerequisites & Inputs

In-scope IP ranges and a port/service inventory.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Scan the in-scope ranges for common internal-service ports.
2. Fingerprint each service and version without triggering destructive scripts.
3. Test authentication: anonymous, default, blank and well-known lab credentials only where authorised.
4. Check read-only metadata or version endpoints that confirm access.
5. Assess the data and control plane exposed, then stop before modifying anything.

## Tool Requirements

nmap, masscan, httpx, netexec, redis-cli, psql, mysql, mongosh.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Port/service inventory, banner/version, authentication response and a redacted read-only proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Show unauthenticated or default-credential access to data or control functions. A reachable port with a login prompt is not sufficient.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Never write to a database or broker. Stop at the first sign of production data and redact it.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [Nmap Network Scanning](https://nmap.org/book/) — `spec`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
