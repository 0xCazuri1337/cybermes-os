---
id: "network-ldap-enum"
name: "LDAP Directory Enumeration"
version: "1.0.0"
class_id: "ldap_enum"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1087/002/"
    title: "MITRE ATT&CK T1087.002 — Domain Account Discovery"
    type: "spec"
  - url: "https://hacktricks.wiki/en/network-services-pentesting/pentesting-ldap.html"
    title: "HackTricks — Pentesting LDAP"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: LDAP Directory Enumeration

## Purpose & Scope

Enumerate users, groups, computers, SPNs and ACLs from an LDAP directory using anonymous or low-privilege bind.

Class: `ldap_enum`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

TCP 389/636 is reachable and a domain or base DN is known.

## Prerequisites & Inputs

A domain/base DN, optional low-privilege credentials, and the LDAP server address.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Discover the base DN and supported LDAP controls.
2. Test anonymous bind and, if authorised, a low-privilege bind.
3. Enumerate users, groups, computers, SPNs, trusts and password-policy attributes.
4. Collect ACL relationships and sessions for path analysis.
5. Rate-limit queries and avoid attributes that trigger logging or lockout.

## Tool Requirements

ldapsearch, windapsearch, netexec, BloodHound, ADExplorer.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Bind identity, LDIF extracts, query filters and timestamps.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Directory data must be returned by the server for the bind identity used. Cached or guessed names are not enumeration.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not modify directory objects or attempt password spraying from this skill. Stop if lockout policy is unknown.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1087.002 — Domain Account Discovery](https://attack.mitre.org/techniques/T1087/002/) — `spec`; accessed 2026-12-04.
- [HackTricks — Pentesting LDAP](https://hacktricks.wiki/en/network-services-pentesting/pentesting-ldap.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
