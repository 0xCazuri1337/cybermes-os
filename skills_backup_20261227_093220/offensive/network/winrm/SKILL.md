---
id: "network-winrm"
name: "WinRM Security Testing"
version: "1.0.0"
class_id: "winrm"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1021/006/"
    title: "MITRE ATT&CK T1021.006 — WinRM"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: WinRM Security Testing

## Purpose & Scope

Assess WinRM exposure, authentication and remote command execution paths.

Class: `winrm`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

TCP 5985/5986 is reachable or Windows remote management is in scope.

## Prerequisites & Inputs

In-scope host and authorised test credentials.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Fingerprint WinRM over HTTP/HTTPS and check authentication schemes.
2. Test authorised credentials and record the shell/command gained.
3. Check whether unencrypted HTTP WinRM exposes credentials or output.
4. Review role-based access and whether low-privilege users can execute commands.
5. Document the exact command proof and any logging observed.

## Tool Requirements

nmap, netexec, evil-winrm, curl, PowerShell.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Service fingerprint, authentication result, command output and transport encryption state.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Remote command execution with authorised credentials or a confirmed misconfiguration. A 5985 banner without auth is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not brute-force accounts. Stop if command execution could alter production state.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1021.006 — WinRM](https://attack.mitre.org/techniques/T1021/006/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
