---
id: "network-exposed-rmm"
name: "Exposed Remote Monitoring and Management"
version: "1.0.0"
class_id: "exposed_rmm"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1219/"
    title: "MITRE ATT&CK T1219 — Remote Access Software"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://www.pentest-book.com/"
    title: "Pentest Book"
    type: "blog"
---

# Skill: Exposed Remote Monitoring and Management

## Purpose & Scope

Find internet-exposed RMM, EDR, MDM or remote-support agents and test for unauthenticated or default-credential access.

Class: `exposed_rmm`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

Open management ports, vendor hostnames, agent certificates, or SaaS RMM URLs reachable from scope.

## Prerequisites & Inputs

In-scope hosts and the vendor's documented ports and auth flows.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Scan for common RMM/EDR/MDM ports and TLS certificates that name the vendor.
2. Fingerprint the product and version from HTTP titles, headers and static assets.
3. Test authentication endpoints for default credentials, anonymous enrolment or weak API keys.
4. Check whether agent enrolment or device APIs expose inventory or command execution.
5. Record the blast radius: what the console can command on enrolled endpoints.

## Tool Requirements

httpx, nmap, nuclei, curl, vendor-specific clients.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Banner/version evidence, authentication responses, and the exact unauthenticated capability observed.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

Demonstrate access to the console or an agent API without valid credentials. A login page alone is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not enrol devices, push commands or alter agent policy. Stop if the console manages production endpoints.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1219 — Remote Access Software](https://attack.mitre.org/techniques/T1219/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [Pentest Book](https://www.pentest-book.com/) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
