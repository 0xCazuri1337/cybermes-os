---
id: "network-linux-privesc"
name: "Linux Privilege Escalation"
version: "1.0.0"
class_id: "linux_privesc"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1068/"
    title: "MITRE ATT&CK T1068 — Exploitation for Privilege Escalation"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Linux Privilege Escalation

## Purpose & Scope

Escalate from a low-privilege Linux account to root by finding misconfigured permissions, services, cron jobs, capabilities or kernel flaws.

Class: `linux_privesc`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

You have a shell on an in-scope Linux host and need higher privilege to complete the objective.

## Prerequisites & Inputs

A low-privilege shell, the OS/kernel version, and authorisation to test the host.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Collect OS, kernel, users, groups, sudo rules and environment.
2. Enumerate SUID/SGID binaries, capabilities, cron jobs, writable service files and PATH issues.
3. Inspect mounted filesystems, NFS exports and container/socket exposure.
4. Map findings to GTFOBins and least-invasive exploits.
5. Prove root with a read-only marker before making any change.

## Tool Requirements

linpeas, pspy, GTFOBins, linux-exploit-suggester, getcap, sudo -l, systemctl.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Enumeration output, the privilege-escalation primitive, and the root-side proof (file hash or id output).

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

You must obtain root or a protected file. A writable file that is never executed, or a kernel version with no working exploit, is not a finding.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Avoid kernel exploits that can panic the host. Stop before modifying system files or persistence.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1068 — Exploitation for Privilege Escalation](https://attack.mitre.org/techniques/T1068/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
