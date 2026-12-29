---
id: "offensive-windows-privesc-hijack"
name: "Windows Executable Hijacking"
version: "1.0.0"
class_id: "windows_privesc_hijack"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1574/"
    title: "MITRE ATT&CK T1574 — Hijack Execution Flow"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/index.html"
    title: "HackTricks — Windows Local Privilege Escalation"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Windows Executable Hijacking

## Purpose & Scope

Find unquoted service paths, writable DLL search paths and other executable-hijack opportunities that yield SYSTEM.

Class: `windows_privesc_hijack`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A Windows host has third-party services, scheduled tasks or privileged processes loading from writable locations.

## Prerequisites & Inputs

A low-privilege shell and authorisation to test the host.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate services with unquoted paths and writable directories.
2. Check DLL search order and writable directories loaded by privileged processes.
3. Inspect scheduled tasks and autoruns for writable binaries or arguments.
4. Confirm the hijack in a lab with a benign payload and capture execution as SYSTEM.
5. Record the exact path, ACL and service/task trigger.

## Tool Requirements

PowerUp, winPEAS, Process Monitor, accesschk, icacls.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

ACL/path evidence, the benign payload, execution identity and the trigger.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The privileged process must execute the attacker-controlled file. A writable directory that is never searched is a false positive.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not place payloads on production systems without approval. Stop if the service is business-critical.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1574 — Hijack Execution Flow](https://attack.mitre.org/techniques/T1574/) — `spec`; accessed 2026-12-04.
- [HackTricks — Windows Local Privilege Escalation](https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
