---
id: "offensive-ad-ldap"
name: "Active Directory LDAP Abuse"
version: "1.0.0"
class_id: "ad_ldap"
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
  - url: "https://hacktricks.wiki/en/network-services-pentesting/pentesting-ldap.html"
    title: "HackTricks — Pentesting LDAP"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Active Directory LDAP Abuse

## Purpose & Scope

Use LDAP against AD to enumerate objects, attributes and ACLs, and to test attribute-level abuse paths.

Class: `ad_ldap`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

LDAP/LDAPS is reachable and a domain base DN is known.

## Prerequisites & Inputs

Domain/base DN and optional low-privilege credentials.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Bind anonymously or with a low-privilege account and discover the base DN.
2. Enumerate users, groups, computers, SPNs, trusts and sensitive attributes.
3. Query `nTSecurityDescriptor` and object ACLs for abuse paths.
4. Collect attribute values that enable Kerberos or delegation attacks.
5. Rate-limit queries and avoid attributes that generate excessive logging.

## Tool Requirements

ldapsearch, windapsearch, netexec, BloodHound, ADExplorer.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Bind identity, LDIF output, filters and timestamps.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

AD must return the attributes for the bind identity used. A guessed DN or cached data is not live enumeration.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not write attributes or modify ACLs. Stop if queries could lock accounts or overload the DC.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1087.002 — Domain Account Discovery](https://attack.mitre.org/techniques/T1087/002/) — `spec`; accessed 2026-12-04.
- [HackTricks — Pentesting LDAP](https://hacktricks.wiki/en/network-services-pentesting/pentesting-ldap.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
