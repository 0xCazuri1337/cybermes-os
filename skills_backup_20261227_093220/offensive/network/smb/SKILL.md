---
id: "network-smb"
name: "SMB Security Testing"
version: "1.0.0"
class_id: "smb"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1021/002/"
    title: "MITRE ATT&CK T1021.002 — SMB/Windows Admin Shares"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: SMB Security Testing

## Purpose & Scope

Assess SMB exposure, signing, null sessions, share permissions and relay/coercion paths.

Class: `smb`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

TCP 445 is reachable or Windows file sharing is in scope.

## Prerequisites & Inputs

In-scope hosts, optional low-privilege credentials, and a lab for relay testing.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Fingerprint SMB version, signing, dialect and guest access.
2. Enumerate shares and test read access with anonymous or low-privilege credentials.
3. Check for null sessions, password policy and users/groups.
4. Assess relay/coercion preconditions without poisoning production traffic.
5. Record the minimal share/file proof and the access identity.

## Tool Requirements

netexec, smbclient, enum4linux-ng, responder, ntlmrelayx.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

SMB negotiation/signing output, share listings, and a redacted file listing or read proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Access to a share or object not intended for the identity used. A reachable SMB service with signing required is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not run SMBGhost or destructive exploits. Stop if relay testing could disrupt authentication.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1021.002 — SMB/Windows Admin Shares](https://attack.mitre.org/techniques/T1021/002/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
