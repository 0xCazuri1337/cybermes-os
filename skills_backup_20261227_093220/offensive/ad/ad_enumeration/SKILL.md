---
id: "offensive-ad-enumeration"
name: "Active Directory Enumeration"
version: "1.0.0"
class_id: "ad_enumeration"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1087/002/"
    title: "MITRE ATT&CK T1087.002 — Domain Account Discovery"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html"
    title: "HackTricks — Active Directory Methodology"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Active Directory Enumeration

## Purpose & Scope

Build a reliable inventory of domains, users, groups, computers, trusts, sessions and policy from an AD environment.

Class: `ad_enumeration`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A domain-joined host or LDAP endpoint is reachable and a domain name is known.

## Prerequisites & Inputs

Domain name, optional low-privilege credentials, and DNS/DC addresses.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Discover the domain, DCs, functional level and trusts.
2. Enumerate users, groups, computers, OUs, SPNs, GPOs and password policy.
3. Collect sessions and privileged group membership for path analysis.
4. Identify unconstrained delegation, Kerberoastable accounts and stale objects.
5. Rate-limit collection and avoid noisy LDAP queries that trigger detections.

## Tool Requirements

netexec, BloodHound, PowerView, ldapsearch, adidnsdump, enum4linux-ng.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Domain/DC facts, object inventories, query transcripts and timestamps.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Objects must be returned by AD or a trusted collector. Guessed naming conventions are not enumeration.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not modify AD objects. Stop if collection would cause replication load or lockouts.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1087.002 — Domain Account Discovery](https://attack.mitre.org/techniques/T1087/002/) — `spec`; accessed 2026-12-04.
- [HackTricks — Active Directory Methodology](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
