---
id: "offensive-ad-ntlm"
name: "NTLM Relay and Coercion"
version: "1.0.0"
class_id: "ad_ntlm"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1557/001/"
    title: "MITRE ATT&CK T1557.001 — NTLM Relay"
    type: "spec"
  - url: "https://attack.mitre.org/techniques/T1187/"
    title: "MITRE ATT&CK T1187 — Forced Authentication"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/ntlm/index.html"
    title: "HackTricks — NTLM"
    type: "blog"
---

# Skill: NTLM Relay and Coercion

## Purpose & Scope

Test whether NTLM authentication can be coerced and relayed to a service that grants elevated access.

Class: `ad_ntlm`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

SMB/LDAP/HTTP signing is not enforced and a coercion primitive is reachable.

## Prerequisites & Inputs

An in-scope network position, a relay target, and authorisation for authentication testing.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Map signing requirements for SMB, LDAP and HTTP across candidate targets.
2. Identify coercion primitives (PetitPotam, PrinterBug, DFSCoerce) that are in scope.
3. Run a relay listener against a target where signing is absent.
4. Trigger coercion from an authorised test host and capture the relayed authentication.
5. Confirm the resulting access and stop before modifying directory objects.

## Tool Requirements

Responder, ntlmrelayx, PetitPotam, Coercer, netexec.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Signing configuration, relay output, coercion request and the target-side access proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The relayed authentication must yield access to the target. A reachable NTLM endpoint with signing required is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not poison production authentication or relay tier-zero accounts without explicit approval. Stop on detection.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1557.001 — NTLM Relay](https://attack.mitre.org/techniques/T1557/001/) — `spec`; accessed 2026-12-04.
- [MITRE ATT&CK T1187 — Forced Authentication](https://attack.mitre.org/techniques/T1187/) — `spec`; accessed 2026-12-04.
- [HackTricks — NTLM](https://hacktricks.wiki/en/windows-hardening/ntlm/index.html) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
