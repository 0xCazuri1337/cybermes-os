---
id: "network-service-enumeration"
name: "Service Enumeration"
version: "1.0.0"
class_id: "service_enumeration"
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
  - url: "https://nmap.org/book/"
    title: "Nmap Network Scanning"
    type: "spec"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Service Enumeration

## Purpose & Scope

Identify open ports, protocols and service versions on in-scope hosts to build a reliable attack surface.

Class: `service_enumeration`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A host or range is in scope and the engagement needs a service inventory.

## Prerequisites & Inputs

In-scope hosts, scan rate limits, and any excluded ports.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Run a fast port discovery pass, then a targeted version scan on open ports.
2. Grab banners and TLS certificates without triggering intrusive scripts.
3. Identify the protocol and product from at least two signals.
4. Record service state, version and any authentication requirement.
5. Prioritise services by exposure and known weakness.

## Tool Requirements

nmap, masscan, httpx, netexec, banner grabbers.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Nmap XML/output, banners, certificate metadata and the scan profile used.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

A service must respond to a protocol probe. Filtered ports and spoofable banners are not confirmed services.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Respect rate limits and stop if the target shows instability. Do not run default NSE scripts that write data.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — `spec`; accessed 2026-12-04.
- [Nmap Network Scanning](https://nmap.org/book/) — `spec`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
