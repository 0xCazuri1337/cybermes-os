---
id: "offensive-ad-delegation"
name: "Active Directory Delegation Abuse"
version: "1.0.0"
class_id: "ad_delegation"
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
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html"
    title: "HackTricks — Active Directory Methodology"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Active Directory Delegation Abuse

## Purpose & Scope

Identify and abuse unconstrained, constrained and resource-based constrained delegation to impersonate privileged users.

Class: `ad_delegation`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

BloodHound shows delegation edges or a computer account is trusted for delegation.

## Prerequisites & Inputs

A domain account, the computer/account objects, and a lab target for ticket use.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate accounts and computers trusted for delegation and their allowed services.
2. For unconstrained delegation, identify a coerced authentication path and capture the forwarded ticket.
3. For constrained delegation, request a service ticket for an allowed SPN as the target user.
4. For RBCD, confirm write access to the target's `msDS-AllowedToActOnBehalfOfOtherIdentity`.
5. Use the ticket against the target service and prove access.

## Tool Requirements

BloodHound, Rubeus, impacket (getST, getTGT), netexec.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Delegation flags, ticket requests, the service ticket/hash and the target-side access proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

A service ticket must be accepted by the target as the impersonated user. Delegation flags without a usable ticket are not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not coerce authentication from production users without approval. Stop if ticket use would modify tier-zero systems.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1134 — Access Token Manipulation](https://attack.mitre.org/techniques/T1134/) — `spec`; accessed 2026-12-04.
- [HackTricks — Active Directory Methodology](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
