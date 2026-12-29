---
id: "offensive-pass-the-hash"
name: "Pass-the-Hash"
version: "1.0.0"
class_id: "pass_the_hash"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1550/002/"
    title: "MITRE ATT&CK T1550.002 — Pass the Hash"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html"
    title: "HackTricks — Active Directory Methodology"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Pass-the-Hash

## Purpose & Scope

Test whether an NTLM hash can be used directly to authenticate to remote services without cracking the password.

Class: `pass_the_hash`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

You have an NTLM hash for an in-scope account and a remote service that accepts NTLM.

## Prerequisites & Inputs

An NTLM hash, target host/service, and authorisation covering the account.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Identify services that accept NTLM and do not require interactive logon.
2. Attempt authentication with the hash using the least invasive protocol.
3. Execute a benign command or read a protected resource to prove access.
4. Record the target, service and account; avoid touching tier-zero systems.
5. Clean up remote artefacts and document detection.

## Tool Requirements

impacket (wmiexec, smbexec, psexec), netexec, Mimikatz.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Authentication result, command output from the target, and the hash reference (redacted).

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The hash must authenticate and grant remote access. A successful NTLM negotiation without command execution is not proof.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not use a real user's hash destructively. Stop on lockout or EDR alerting.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1550.002 — Pass the Hash](https://attack.mitre.org/techniques/T1550/002/) — `spec`; accessed 2026-12-04.
- [HackTricks — Active Directory Methodology](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
