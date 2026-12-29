---
id: "offensive-adcs-abuse"
name: "Active Directory Certificate Services Abuse"
version: "1.0.0"
class_id: "adcs_abuse"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1649/"
    title: "MITRE ATT&CK T1649 — Steal or Forge Authentication Certificates"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html"
    title: "HackTricks — Active Directory Methodology"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Active Directory Certificate Services Abuse

## Purpose & Scope

Find vulnerable AD CS certificate templates and enrollment endpoints that allow privilege escalation or domain persistence.

Class: `adcs_abuse`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

AD CS is installed, a CA is reachable, or certificate enrollment is exposed over HTTP/SMB.

## Prerequisites & Inputs

A domain account, CA/template inventory, and authorisation to request certificates.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate CAs, templates, enrollment services and ACLs.
2. Check for ESC1-ESC8 conditions: client auth, enrollee-supplied subject, weak ACLs, web enrollment, NTLM relay.
3. Request a certificate for an authorised test identity and inspect the SAN/attributes.
4. Use the certificate to authenticate and prove the resulting access.
5. Record the template, CA and request parameters.

## Tool Requirements

Certipy, Certify, BloodHound, netexec, Rubeus.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Template configuration, certificate request/response, certificate metadata and authentication proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

A certificate must be issued with the privileged identity and accepted for authentication. A template that looks weak but cannot be enrolled is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not request certificates for real privileged users without approval. Stop if issuance could affect PKI trust.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1649 — Steal or Forge Authentication Certificates](https://attack.mitre.org/techniques/T1649/) — `spec`; accessed 2026-12-04.
- [HackTricks — Active Directory Methodology](https://hacktricks.wiki/en/windows-hardening/active-directory-methodology/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
