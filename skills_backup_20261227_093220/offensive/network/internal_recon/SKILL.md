---
id: "network-internal-recon"
name: "Internal Reconnaissance"
version: "1.0.0"
class_id: "internal_recon"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1018/"
    title: "MITRE ATT&CK T1018 — Remote System Discovery"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Internal Reconnaissance

## Purpose & Scope

From an initial foothold, map reachable hosts, services, identities and trust relationships without triggering defences.

Class: `internal_recon`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

You have a low-privilege shell or agent on an in-scope host.

## Prerequisites & Inputs

Foothold access, the authorised internal ranges, and a logging/EDR assumption.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Collect routes, ARP/neighbour tables, DNS suffixes and local credentials without dumping secrets.
2. Ping-sweep and port-scan only the authorised ranges at a low rate.
3. Enumerate domain membership, trusts, shares and accessible services.
4. Identify credential material and sessions already present on the host.
5. Prioritise the shortest path to the engagement objective and record detections.

## Tool Requirements

nmap, netexec, arp-scan, responder, PowerView, BloodHound, native OS commands.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Host/service inventory, command output, timestamps and the scanner rate/profile used.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Confirm live hosts and services with a second protocol or authenticated check. ARP entries alone are not proof of reachability.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Stop if scanning causes outages or trips EDR in a way that jeopardises the engagement. Respect scope boundaries strictly.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1018 — Remote System Discovery](https://attack.mitre.org/techniques/T1018/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
