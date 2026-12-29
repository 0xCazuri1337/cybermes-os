---
id: "offensive-password-attacks"
name: "Password Attacks and Spraying"
version: "1.0.0"
class_id: "password_attacks"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1110/"
    title: "MITRE ATT&CK T1110 — Brute Force"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/password-spraying.html"
    title: "HackTricks — Password spraying"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Password Attacks and Spraying

## Purpose & Scope

Test password policy and credential strength with controlled spraying while avoiding lockouts.

Class: `password_attacks`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A valid username list and an authentication endpoint are in scope.

## Prerequisites & Inputs

A user list, the password/lockout policy, and a small candidate password set.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Determine lockout threshold, observation window and password policy.
2. Validate usernames without passwords using Kerberos or low-noise methods.
3. Spray a small set of likely passwords at a rate below the lockout threshold.
4. Stop immediately on any lockout indication and record the boundary.
5. Validate any hit and document the account, service and timing.

## Tool Requirements

netexec, hydra, kerbrute, custom rate-limited scripts.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Policy, spray parameters, per-account results and the exact stop condition.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

A valid credential must authenticate to a real service. A username enumeration response is not a password finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Never spray without a known lockout policy. Stop on the first lockout and do not target real users destructively.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/) — `spec`; accessed 2026-12-04.
- [HackTricks — Password spraying](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/password-spraying.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
