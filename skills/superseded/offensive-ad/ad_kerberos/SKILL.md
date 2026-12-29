---
id: "offensive-ad-kerberos"
name: "Kerberos Attack Techniques"
version: "1.0.0"
class_id: "ad_kerberos"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1558/"
    title: "MITRE ATT&CK T1558 — Steal or Forge Kerberos Tickets"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/kerberos-authentication.html"
    title: "HackTricks — Kerberos authentication"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Kerberos Attack Techniques

## Purpose & Scope

Test Kerberos weaknesses including Kerberoasting, AS-REP roasting, ticket forgery and delegation ticket abuse.

Class: `ad_kerberos`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

Kerberos is in use and the domain exposes service accounts or weak encryption.

## Prerequisites & Inputs

A low-privilege domain account, DC address, and a cracking rig.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate accounts with SPNs and accounts without pre-authentication.
2. Request service or AS-REP tickets and record the encryption types.
3. Crack the tickets offline with an appropriate wordlist.
4. Where authorised, attempt ticket forgery only with recovered krbtgt or service keys.
5. Validate the recovered credential against the intended service.

## Tool Requirements

Rubeus, impacket (GetUserSPNs, GetNPUsers), hashcat, BloodHound.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Ticket requests, encrypted ticket hashes, cracking results and service validation.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

A cracked password or a forged ticket accepted by the DC/service. RC4-only support alone is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not request massive ticket volumes or crack beyond the engagement window. Stop if lockout or detection thresholds are reached.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1558 — Steal or Forge Kerberos Tickets](https://attack.mitre.org/techniques/T1558/) — `spec`; accessed 2026-12-04.
- [HackTricks — Kerberos authentication](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/kerberos-authentication.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
