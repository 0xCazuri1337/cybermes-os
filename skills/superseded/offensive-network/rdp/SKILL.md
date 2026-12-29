---
id: "network-rdp"
name: "RDP Exposure and Access"
version: "1.0.0"
class_id: "rdp"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1021/001/"
    title: "MITRE ATT&CK T1021.001 — RDP"
    type: "spec"
  - url: "https://hacktricks.wiki/en/network-services-pentesting/pentesting-rdp.html"
    title: "HackTricks — Pentesting RDP"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: RDP Exposure and Access

## Purpose & Scope

Assess RDP exposure, authentication posture and remote-desktop access paths.

Class: `rdp`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

TCP 3389 is reachable or an RDP gateway is advertised.

## Prerequisites & Inputs

In-scope host, optional authorised credentials, and a client with NLA support.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Fingerprint RDP and determine NLA, TLS and encryption settings.
2. Check for known pre-auth vulnerabilities without exploiting them.
3. Test authorised credentials and record the desktop/session gained.
4. Review drive/clipboard redirection and gateway policies for data exposure.
5. Document account lockout and MFA behaviour.

## Tool Requirements

nmap, rdp-sec-check, xfreerdp, netexec, Mimikatz (lab) for credential testing.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Port/service output, NLA/encryption settings, authentication result and a redacted desktop proof.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Interactive access with authorised credentials or a vendor-confirmed vulnerability. A bare 3389 banner is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not brute-force accounts. Stop if lockout or MFA bypass would affect real users.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1021.001 — RDP](https://attack.mitre.org/techniques/T1021/001/) — `spec`; accessed 2026-12-04.
- [HackTricks — Pentesting RDP](https://hacktricks.wiki/en/network-services-pentesting/pentesting-rdp.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
