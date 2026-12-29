---
id: "offensive-windows-privesc-service"
name: "Windows Service Permission Abuse"
version: "1.0.0"
class_id: "windows_privesc_service"
category: "offensive"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1574/011/"
    title: "MITRE ATT&CK T1574.011 — Services Registry Permissions Weakness"
    type: "spec"
  - url: "https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/index.html"
    title: "HackTricks — Windows Local Privilege Escalation"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Windows Service Permission Abuse

## Purpose & Scope

Test weak service permissions and registry ACLs that let a low-privilege user reconfigure a service to run code as SYSTEM.

Class: `windows_privesc_service`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A low-privilege user can modify a service binary path, registry key or service DACL.

## Prerequisites & Inputs

A low-privilege shell and authorisation to change a non-critical service.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate services and their DACLs, binary paths and registry permissions.
2. Identify a service the controlled user can reconfigure without restarting the host.
3. Test the change on a non-critical service with a benign payload.
4. Capture execution as SYSTEM and restore the original configuration.
5. Record the original and modified values.

## Tool Requirements

accesschk, sc, reg, PowerUp, winPEAS.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Service/registry ACL output, the change, execution proof and the rollback.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The modified service must start the payload under a higher-privilege account. A writable registry key with no service impact is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not modify critical services. Stop if a restart could cause an outage.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1574.011 — Services Registry Permissions Weakness](https://attack.mitre.org/techniques/T1574/011/) — `spec`; accessed 2026-12-04.
- [HackTricks — Windows Local Privilege Escalation](https://hacktricks.wiki/en/windows-hardening/windows-local-privilege-escalation/index.html) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
