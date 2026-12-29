---
id: "network-service-enumeration-detail"
name: "Deep Service Enumeration"
version: "1.0.0"
class_id: "service_enumeration_detail"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1046/"
    title: "MITRE ATT&CK T1046 — Network Service Discovery"
    type: "spec"
  - url: "https://hacktricks.wiki/"
    title: "HackTricks"
    type: "blog"
  - url: "https://github.com/swisskyrepo/PayloadsAllTheThings"
    title: "PayloadsAllTheThings"
    type: "blog"
---

# Skill: Deep Service Enumeration

## Purpose & Scope

Go beyond banners to enumerate users, shares, databases, mailboxes, queues and other service-specific objects.

Class: `service_enumeration_detail`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A confirmed service warrants deeper, protocol-specific enumeration.

## Prerequisites & Inputs

Confirmed service endpoints, optional low-privilege credentials, and protocol tooling.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Select the protocol-specific enumerator for the confirmed service.
2. Test anonymous or low-privilege access first.
3. Enumerate objects: shares, users, databases, queues, buckets and configuration.
4. Collect only metadata needed to prove access; avoid bulk data extraction.
5. Record the exact command, identity and returned object list.

## Tool Requirements

netexec, smbclient, ldapsearch, redis-cli, psql, mysql, mongosh, enum4linux-ng.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Command transcripts, object listings, and redacted proof of access.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

The service must return objects for the identity used. A version banner or a login prompt is not deep enumeration.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not modify objects, send messages, or dump large datasets. Stop at the first sign of personal data.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1046 — Network Service Discovery](https://attack.mitre.org/techniques/T1046/) — `spec`; accessed 2026-12-04.
- [HackTricks](https://hacktricks.wiki/) — `blog`; accessed 2026-12-04.
- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings) — `blog`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
