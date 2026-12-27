# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-27 09:34 — 1 diff lines
- items: 21 (supported 21), FP rules 6, chains 1, state mature

```diff
(initial generation, 2026-12-27)
```

## 2026-12-27 09:47 — 105 diff lines
- items: 21 (supported 21), FP rules 6, chains 1, state mature

```diff
--- dns_enum@current
+++ dns_enum@new
@@ -2,7 +2,7 @@
 id: "dns_enum-hunting"
 name: "DNS Enumeration"
 class_id: "dns_enum"
-category: "web"
+category: "network"
 version: "1.0.0"
 status: "active"
 description: Use when hunting DNS Enumeration in a net target. Ordered prerequisites, signals, techniques, validation bar and false-positive rules.
@@ -147,3 +147,93 @@
 > Ordered prerequisites, the validation bar and the false-positive rules below are the authority: this block is the mechanics, those are the standard.
 ---
 Full class document: `skills/network/infrastructure/dns_enum/DIGEST.md` · retrieve more with `python -m wks.cli search "<query>" --class-id dns_enum`
+
+
+## Purpose & Scope
+
+Hunting skill for **DNS Enumeration** (class `dns_enum`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 21 curated items (21 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+
+
+## Trigger Conditions
+
+Engage when recon surfaces the entry points listed under Recon signals, or when a target's behaviour matches a technique below. Do not start without the prerequisites.
+
+
+## Prerequisites & Inputs
+
+- A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the correct behaviour.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is wrong, and a refused or silent AXFR is not a clean configuration, if the transfer succeeds from a nameserver that is not in the zone's declared secondary set, or if a secondaries-permitted ACL is missing so any address can pull the whole zone. Success from a non-secondary address is the disproof for the expectation claim; but note that refusal from a genuinely non-secondary server does prove the zone is closed for that host, so the expectation still holds there.
+  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.rfc-editor.org/rfc/rfc1912.html>
+
+
+## Authorization Requirements
+
+Explicit, written authorization for the engagement scope is required before any request leaves the lab. This skill carries `can_authorize: false` and `execution_allowed: false`; it may only be run against targets present in an approved allowlist. Stop immediately if scope or authorization is ambiguous.
+
+
+## Methodology
+
+- A DNS zone enumerates every host in a namespace without touching it, and an AXFR zone transfer returns the entire zone, so one query against a misconfigured server replaces host discovery.  _(merged 1 duplicate row(s))_
+  - **Disproof:** If an AXFR request from an unauthorized source is refused, or the server only answers transfers to configured secondaries, then the zone cannot be enumerated this way and discovery requires per-host probing.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
+- A negative answer from a DNSSEC-signed zone that uses NSEC rather than NSEC3 carries the next existing owner name in its authority section, so an anonymous client can follow that chain and walk the whole zone without an AXFR.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Wrong if the zone publishes NSEC3 rather than NSEC, because the owner and next-owner names are salted hashes and no plaintext successor is returned to follow; equally wrong if minimally covering NSEC records are served, since the span then brackets only the queried label and nothing else is disclosed. Also wrong if the authority section of the negative response is empty, which is the unsigned or opt-out case where one name is never linked to the next. A walk that terminates after a single query, or that returns only names already obtainable from NS, SOA, MX and service-record queries, reveals nothing the public surface did not already publish.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc4034.html> · <https://blog.apnic.net/2023/01/17/subdomain-enumeration-with-dnssec/> · <https://svn.nmap.org/nmap/scripts/dns-nsec-enum.nse>
+- The value of a zone transfer is proportional to what the zone's NS and SOA records already imply, so enumerate those records first to size the transfer, then use the transfer to recover only the names those records never exposed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is wrong, and the transfer added no enumeration value, if every record it returned was already obtainable from NS, SOA, MX, TXT and service-record queries against the public zone, so no name was concealed by the refusal to transfer; or the transfer returned only the SOA and a single NS RRset matching the authoritative set. In that case the correct finding is a closed zone, not a disclosure, and the enumeration value of the attempt is nil.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
+- Zone transfer or a misconfigured DNS service reveals the internal host inventory that no port scan would expose.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the authoritative server refuses AXFR and out-of-zone queries, so the internal inventory is never returned.
+  - Sources: <https://attack.mitre.org/techniques/T1016/001/> · <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
+
+
+## Tool Requirements
+
+Use the tools named in the technique list (httpx, nuclei, ffuf, burp, curl or equivalents as appropriate). Record the exact tool, version and invocation in the evidence bundle so every result is reproducible.
+
+
+## Evidence Collection
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the...  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (dns_enum.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>
+
+
+## Validation & False-Positive Rejection
+
+- A recursive resolver that walks the hierarchy when further lookup is required proves DNS enumeration control when the resolver path differs from an authoritative query.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the recursive resolver returns the same answer path as the authoritative query and the response matches the baseline, so the resolver did not change the walk. The distinguishing check is the resolver response versus the authoritative baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1016/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
+- A refused DNS zone transfer proves the zone is not AXFR-open, not that no records were retrieved; enumeration evidence requires a returned record set from the transfer, an NSEC walk, or a secondary resolver.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The transfer or an equivalent anonymous read returns an actual record set beyond SOA and NS, or an NSEC chain yields NXDOMAIN proofs for names that resolve elsewhere, showing records were retrieved without authentication.
+  - Sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2019-0851> · <https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/>
+- A zone-transfer disclosure is validated only by showing a full multi-record answer whose SOA serial is current and whose names exceed the public NS/SOA/MX set, because an empty or serial-stale answer is a replica, not a disclosure.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The validation fails, and the transfer is not a disclosure, if the returned SOA serial is older than the publicly queryable serial (stale replica); the answer contains the SOA but no additional owner names; every returned record was already obtainable through normal public queries; or the transfer succeeded only from an address inside the declared secondary set, which is the designed replication path rather than an exposure. A current serial plus at least one name absent from the public set is what the finding requires.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://www.rfc-editor.org/rfc/rfc1912.html>
+
+Reject a candidate unless it survives the validation bar above and none of the false-positive rules below apply. A finding that cannot be reproduced deterministically is not a finding.
+- **A DNS server that answers queries proves zone enumeration is possible** — killed by: the zone transfer was refused and only ordinary lookups were answered, so the zone could not be enumerated
+- **Subdomain names in a certificate prove subdomain enumeration** — killed by: none of the certificate names resolved and the DNS server returned no records for them, so enumeration produced no live subdomains
+- **An AXFR refused by every authoritative nameserver, returning REFUSED or NOTAUTH with an SOA in the authority section, is a closed zone and not a DNS disclosure, provided the same refusal is observed from an address outside the declared secondary set.** — killed by: The rule is wrong, and the zone is exposed, if any authoritative nameserver returns a full RRsets transfer to an address outside its declared secondary set; if the response is a truncated or partial transfer (SOA plus a subset of records) rather than a clean refusal; if the SOA serial in the refusal differs from the publicly queryable serial, indicating the authority is serving different data than the public view; or if a secondaries-permitted ACL is absent and any source address is served. A partial answer is a leak, not a closure.
+- **An SOA record in the answer proves zone enumeration is possible** — killed by: the transfer returned REFUSED with the public SOA and no zone records, identical to the plain query, so no enumeration occurred
+
+
+## Output Format
+
+Emit a structured finding: title, class_id, target, endpoint, severity, hypothesis, reproduction steps, evidence ids, impact and remediation. Link every claim to the evidence rows that support it.
+
+
+## Failure & Stop Conditions
+
+Stop when the target is out of scope, authorization is ambiguous, the technique is destructive without permission, or the validation bar cannot be met. Record the stop reason in the evidence bundle.
+
+
+## References & Provenance
+
+- CWE: CWE-200
+- Full class document and provenance: see the digest linked below.
+
+
+## Version History
+
+- 1.0.0: regenerated from the canonical store by wks/skillgen.py; content derived from gated, cited items only.
```

## 2026-12-27 12:28 — 20 diff lines
- items: 21 (supported 21), FP rules 6, chains 3, state mature

```diff
--- dns_enum@current
+++ dns_enum@new
@@ -20,7 +20,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 21 items, 21 supported, 6 FP rules, 1 chains
+> evidence: 21 items, 21 supported, 6 FP rules, 3 chains
 > maturity: **mature**
 
 DNS names hosts and services, so a zone disclosure enumerates the network without touching it.
@@ -151,7 +151,7 @@
 
 ## Purpose & Scope
 
-Hunting skill for **DNS Enumeration** (class `dns_enum`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 21 curated items (21 supported), 6 false-positive rules, 1 chains. This document is METHODOLOGY, never authority.
+Hunting skill for **DNS Enumeration** (class `dns_enum`, surface `net`, CWE CWE-200, OWASP —). Scope: detect and validate this weakness class against in-scope targets only. 21 curated items (21 supported), 6 false-positive rules, 3 chains. This document is METHODOLOGY, never authority.
 
 
 ## Trigger Conditions
```
