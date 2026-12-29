---
id: "offensive-ad-group-policy"
name: "Active Directory Group Policy Abuse"
version: "1.0.0"
class_id: "ad_group_policy"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1484/001/"
    title: "MITRE ATT&CK T1484.001 — Group Policy Modification"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html"
    title: "HackTricks — Active Directory Methodology"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Active Directory Group Policy Abuse

## Purpose & Scope

Assess who can read, modify or link Group Policy Objects and whether that control yields code execution or privilege escalation.

Class: `ad_group_policy`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

The controlled principal has GPO write/link rights or can edit a GPO consumed by privileged hosts.

## Prerequisites & Inputs

A domain account and the GPO/OU inventory.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate GPOs, their links, security filtering and the principals with edit rights.
2. Identify a GPO applied to a target OU containing privileged users or computers.
3. Determine the least noisy modification (for example, a scoped scheduled task or logon script).
4. Apply the change in a lab or with explicit approval and capture execution.
5. Revert the GPO and link state, then document the change window.

## Tool Requirements

PowerView, Grouper, SharpGPOAbuse, BloodHound, gpresult.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

GPO links/ACLs, the modification, execution proof and the rollback confirmation.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The GPO must apply to the target and the payload must execute. Write access to an unlinked or unused GPO is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Never modify a production GPO without a rollback plan. Stop if the change could affect many hosts or break policy.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1484.001 — Group Policy Modification](https://attack.mitre.org/techniques/T1484/001/) — `spec`; accessed 2026-12-04.
- [HackTricks — Active Directory Methodology](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
