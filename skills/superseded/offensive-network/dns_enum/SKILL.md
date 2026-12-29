---
id: "network-dns-enum"
name: "DNS Enumeration"
version: "1.0.0"
class_id: "dns_enum"
category: "network"
tier: "experimental"
status: "active"
author: "agent"
created: "2026-12-04"
updated: "2026-12-04"
references:
  - url: "https://attack.mitre.org/techniques/T1590/002/"
    title: "MITRE ATT&CK T1590.002 — DNS"
    type: "spec"
  - url: "https://hacktricks.wiki/en/network-services-pentesting/pentesting-dns.html"
    title: "HackTricks — Pentesting DNS"
    type: "blog"
  - url: "https://nmap.org/book/"
    title: "Nmap Network Scanning"
    type: "spec"
---

# Skill: DNS Enumeration

## Purpose & Scope

Map DNS records, subdomains, mail and service infrastructure, and test for zone-transfer or cache weaknesses.

Class: `dns_enum`. Boundary: testing is limited to explicitly authorised targets; destructive actions, real-user impact and out-of-scope third parties are excluded.

## Trigger Conditions

A domain or IP range is in scope and DNS is the first reachable service.

## Prerequisites & Inputs

In-scope domains, resolver addresses, and passive enumeration sources.

Written authorization naming the target, time window and permitted techniques.

## Authorization Requirements

Only operate inside a signed engagement scope. Confirm the in-scope hosts, allowed techniques, credential-handling rules and the emergency stop contact before the first request. Do not test third-party or shared infrastructure that is not explicitly named in the scope.

## Methodology

1. Enumerate A, AAAA, MX, NS, TXT, SOA, CNAME and SRV records from authoritative and recursive resolvers.
2. Attempt AXFR against each authoritative name server.
3. Brute-force and permute subdomains with a scoped wordlist, then resolve and fingerprint them.
4. Check wildcard behaviour and DNSSEC configuration.
5. Record the infrastructure relationships (mail, CDN, cloud, third-party).

## Tool Requirements

dig, dnsx, subfinder, amass, fierce, whois.

Record exact tool versions and command lines; prefer the least invasive tool that answers the question.

## Evidence Collection

Query/response pairs, authoritative server identities, zone-transfer output and resolved host lists.

Store request/response or command output with timestamps and SHA-256; redact secrets and personal data before sharing.

## Validation & False-Positive Rejection

A zone transfer must return authoritative records; a wildcard A record is not a discovered host. Confirm subdomains with a second source.

Record the rejection criteria and re-test with a second independent method before reporting.

## Output Format

Emit a structured finding with: title, class_id, target, endpoint or host, severity, hypothesis, exact reproduction steps, evidence ids, observed impact, and the false-positive check that was performed. Keep secrets and personal data redacted.

## Failure & Stop Conditions

Do not flood authoritative servers. Stop if rate limits or operational alerts are triggered.

Also stop on scope ambiguity, unexpected personal data, or any sign of production impact.

## References & Provenance

- [MITRE ATT&CK T1590.002 — DNS](https://attack.mitre.org/techniques/T1590/002/) — `spec`; accessed 2026-12-04.
- [HackTricks — Pentesting DNS](https://hacktricks.wiki/en/network-services-pentesting/pentesting-dns.html) — `blog`; accessed 2026-12-04.
- [Nmap Network Scanning](https://nmap.org/book/) — `spec`; accessed 2026-12-04.

## Version History

- 1.0.0 (2026-12-04): initial research-backed skill. References fetched and verified on 2026-12-04; tier `experimental` pending live validation.
