---
id: "offensive-ad-acl-abuse"
name: "Active Directory ACL Abuse"
version: "1.0.0"
class_id: "ad_acl_abuse"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1098/"
    title: "MITRE ATT&CK T1098 — Account Manipulation"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html"
    title: "HackTricks — Active Directory Methodology"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Active Directory ACL Abuse

## Purpose & Scope

Find and abuse delegated Active Directory permissions that let a low-privilege principal control users, groups, computers or the domain.

Class: `ad_acl_abuse`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

You have a domain account and BloodHound/PowerView shows writable ACL edges.

## Prerequisites & Inputs

A low-privilege domain account and the domain name.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate ACL edges for the controlled principal: GenericAll, WriteDACL, WriteOwner, ForceChangePassword, AddMember.
2. Map the shortest path to a tier-zero asset and confirm the edge with a second collector.
3. Choose the least invasive abuse primitive (for example, targeted password reset or group add).
4. Execute with an authorised test object and capture the resulting access.
5. Restore the object state if the engagement requires it and record the change.

## Tool Requirements

BloodHound, PowerView, impacket, netexec, ADACLScanner.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

ACL edge output, object DN, the abuse command and the before/after access proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The ACL must actually grant the claimed control and the abuse must change access. A writable attribute with no security impact is a false positive.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not modify tier-zero objects or domain ACLs. Stop if the abuse would break authentication or replication.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/) — `spec`; accessed 2026-12-04.
- [HackTricks — Active Directory Methodology](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
