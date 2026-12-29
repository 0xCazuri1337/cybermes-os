---
id: "offensive-windows-privesc-token"
name: "Windows Token Impersonation"
version: "1.0.0"
class_id: "windows_privesc_token"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1134/"
    title: "MITRE ATT&CK T1134 — Access Token Manipulation"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/index.html"
    title: "HackTricks — Windows Local Privilege Escalation"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Windows Token Impersonation

## Purpose & Scope

Assess token privileges and impersonation primitives that can elevate a service account to SYSTEM.

Class: `windows_privesc_token`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

The compromised account holds SeImpersonate, SeAssignPrimaryToken or SeDebug, or a privileged token is reachable.

## Prerequisites & Inputs

A low-privilege service account shell and authorisation to test the host.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate token privileges and the integrity level of the current process.
2. Identify a suitable impersonation primitive for the OS version.
3. Use a benign command to prove impersonation as SYSTEM.
4. Record the privilege, primitive and execution identity.
5. Restore the environment and remove tooling.

## Tool Requirements

whoami /priv, PotatoFamily, PrintSpoofer, SweetPotato, JuicyPotato, Mimikatz.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Token privilege output, the primitive used, and the SYSTEM-level command output.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The token primitive must yield a higher-integrity execution context. A privilege that is present but cannot be used is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not run token exploits that can crash services. Stop if the host is a domain controller or critical server.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1134 — Access Token Manipulation](https://attack.mitre.org/techniques/T1134/) — `spec`; accessed 2026-12-04.
- [HackTricks — Windows Local Privilege Escalation](https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
