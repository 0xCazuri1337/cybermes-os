---
id: "offensive-credential-access"
name: "Windows Credential Access"
version: "1.0.0"
class_id: "credential_access"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1003/"
    title: "MITRE ATT&CK T1003 — OS Credential Dumping"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Windows Credential Access

## Purpose & Scope

Assess whether credentials can be extracted from Windows memory, registry hives, DPAPI or directory replication.

Class: `credential_access`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

You have local admin or a privileged domain context on an in-scope host.

## Prerequisites & Inputs

A foothold with the required privilege and authorisation to access credential stores.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Confirm the privilege level and the credential stores reachable from the host.
2. Prefer non-destructive reads: SAM/LSA secrets, cached credentials, DPAPI blobs.
3. For domain-wide access, use DCSync only with explicit authorisation.
4. Extract only the minimum proof and avoid storing plaintext secrets in reports.
5. Record the source store, the identity recovered and the validation path.

## Tool Requirements

Mimikatz, impacket secretsdump, netexec, reg save, DPAPI tools.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Command output with hashes redacted, the source store, and a validation of one recovered credential.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The recovered material must authenticate or decrypt a protected secret. A readable registry key with no usable credential is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not dump LSASS on production hosts without approval. Stop if extraction could crash a critical system.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1003 — OS Credential Dumping](https://attack.mitre.org/techniques/T1003/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
