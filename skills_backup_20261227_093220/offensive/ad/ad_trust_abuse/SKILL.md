---
id: "offensive-ad-trust-abuse"
name: "Active Directory Trust Abuse"
version: "1.0.0"
class_id: "ad_trust_abuse"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1482/"
    title: "MITRE ATT&CK T1482 — Domain Trust Discovery"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html"
    title: "HackTricks — Active Directory Methodology"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Active Directory Trust Abuse

## Purpose & Scope

Enumerate and abuse forest/domain trusts, including SID history, trust keys and cross-domain access paths.

Class: `ad_trust_abuse`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

The environment contains multiple domains or forests and a trust is reachable.

## Prerequisites & Inputs

A domain account, trust inventory, and authorisation covering both sides of the trust.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate trusts, direction, transitivity and forest configuration.
2. Identify SID history, trust keys and cross-domain group memberships.
3. Map users/groups in the trusted domain that grant access in the trusting domain.
4. Use the least invasive cross-domain path and prove access to one target resource.
5. Record the trust direction and the exact identity used.

## Tool Requirements

PowerView, BloodHound, impacket, Mimikatz, netexec.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Trust inventory, SID/group mappings and cross-domain access proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Access must cross the trust boundary. A visible trust relationship with no usable path is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not forge trust keys unless explicitly authorised. Stop if cross-domain changes could affect the partner organisation.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1482 — Domain Trust Discovery](https://attack.mitre.org/techniques/T1482/) — `spec`; accessed 2026-12-04.
- [HackTricks — Active Directory Methodology](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
