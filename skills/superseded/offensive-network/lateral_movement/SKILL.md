---
id: "network-lateral-movement"
name: "Lateral Movement"
version: "1.0.0"
class_id: "lateral_movement"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1021/"
    title: "MITRE ATT&CK T1021 — Remote Services"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Lateral Movement

## Purpose & Scope

Move from one compromised host to another using legitimate credentials, tickets or remote services while staying within scope.

Class: `lateral_movement`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

You hold credentials, hashes or tickets that may be valid on another in-scope host.

## Prerequisites & Inputs

A foothold, recovered identity material, and the authorised target list.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Inventory credentials, tickets and sessions, and map them to candidate hosts.
2. Test authentication with the least invasive protocol first (SMB/WinRM/SSH).
3. Use pass-the-hash or pass-the-ticket only where the protocol and policy allow it.
4. Execute a benign command on the target to prove control, then clean up artefacts.
5. Record each hop, the credential used and any alerts or lockouts.

## Tool Requirements

netexec, impacket, RDP clients, SSH, WinRM, PsExec/WMI, BloodHound paths.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Authentication logs, command output from the target, the credential/ticket reference, and a timeline of hops.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Command execution or data access on a second host must be proven. A successful authentication alone does not prove remote control.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Stop on account lockout, EDR alerting or scope ambiguity. Never reuse a real user's credentials destructively.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1021 — Remote Services](https://attack.mitre.org/techniques/T1021/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
