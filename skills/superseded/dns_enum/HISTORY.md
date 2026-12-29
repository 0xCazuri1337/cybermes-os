# History

Append-only. Each entry records WHY the skill changed, not just that it did. Improvement means better hunting behaviour, not more text.

## 2026-12-05 14:56 — 1 diff lines
- items: 50 (supported 0), FP rules 4, chains 1, state researching
- still missing: supported_items

```diff
(initial generation, 2026-12-05)
```

## 2026-12-05 16:21 — 108 diff lines
- items: 50 (supported 21), FP rules 6, chains 1, state mature

```diff
--- dns_enum@current
+++ dns_enum@new
@@ -15,13 +15,103 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 50 items, 0 supported, 4 FP rules, 1 chains
-> maturity: **researching** — missing: supported_items
+> evidence: 50 items, 21 supported, 6 FP rules, 1 chains
+> maturity: **mature**
 
 DNS names hosts and services, so a zone disclosure enumerates the network without touching it.
 
 **Also called:** dns enumeration, zone transfer, axfr, dns zone, zone walking, ad integrated dns, srv record, dns records
 
+
+## Prerequisites (do not start without these)
+
+- A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the correct behaviour.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The claim is wrong, and a refused or silent AXFR is not a clean configuration, if the transfer succeeds from a nameserver that is not in the zone's declared secondary set, or if a secondaries-permitted ACL is missing so any address can pull the whole zone. Success from a non-secondary address is the disproof for the expectation claim; but note that refusal from a genuinely non-secondary server does prove the zone is closed for that host, so the expectation still holds there.
+  - Sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.rfc-editor.org/rfc/rfc1912.html>
+
+## Techniques (what to change)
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
+## Tests
+
+- A wildcard DNS record synthesises an answer for every name under its owner, so a subdomain bruteforce returns a hit for every candidate and the wildcard payload must be probed and subtracted before any discovered hostname is believed.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not a finding when a randomly generated label under the parent comes back NXDOMAIN from every authoritative nameserver, because nothing is being synthesised and the candidate list needs no subtraction at all; likewise not a finding when the parent answers non-existent names with a distinct per-name address, since address-set subtraction then removes nothing and the surviving names are still fabrications. Reject too when the repeated address is shared hosting rather than a catch-all, where unrelated real names coincidentally share one address, and when the candidate was never resolved against the target's own authoritative server at all but taken from a passive certificate or archive list, which is passive discovery and not this test.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1034.html> · <https://unit42.paloaltonetworks.com/wildcard-dns-abuse/> · <https://digi.ninja/blog/dns_wildcard_recon.php>
+- DNS zone transfer (AXFR) is proved by requesting a zone transfer from the authoritative nameserver and receiving the full zone records in the response.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the AXFR request is refused (REFUSED or connection closed) and a normal A query for a known name still resolves, so no zone transfer was served.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
+- Querying an authoritative nameserver directly and inspecting the authority section of a negative response proves DNS enumeration when the negative reply lists other records.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when a query for an unlisted name returns an authority section identical to the random-name control with no extra records, so enumeration did not occur. The distinguishing check is the authority section for the unlisted name versus the baseline.
+  - Sources: <https://attack.mitre.org/techniques/T1016/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
+
+## Validation bar (how to prove it)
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
+## False-positive rules (when to reject it)
+
+- An AXFR refused by every authoritative nameserver, returning REFUSED or NOTAUTH with an SOA in the authority section, is a closed zone and not a DNS disclosure, provided the same refusal is observed from an address outside the declared secondary set.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The rule is wrong, and the zone is exposed, if any authoritative nameserver returns a full RRsets transfer to an address outside its declared secondary set; if the response is a truncated or partial transfer (SOA plus a subset of records) rather than a clean refusal; if the SOA serial in the refusal differs from the publicly queryable serial, indicating the authority is serving different data than the public view; or if a secondaries-permitted ACL is absent and any source address is served. A partial answer is a leak, not a closure.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths>
+- Reject a dns_enum finding until it is distinguished from the adjacent behaviour this class also covers. "A zone transfer that returns internal hostnames supplies the candidate subdomain list that turns a dangling DNS record into a takeover, because the transfer reveals names that public certificate and archive sources never listed and those..." and "A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.  _(merged 1 duplicate row(s))_
+  - **Disproof:** This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A zone-transfer attempt is only an unexpected probe when the target na" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top> · <https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/>
+
+## Evidence requirements
+
+- A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the...  _(merged 1 duplicate row(s))_
+  - **Disproof:** Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (dns_enum.fp_rule.auto.derived) states the full boundary.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>
+
+## Variants
+
+- A DNS enumeration variant maps computer names to IP addresses through DNS, so querying the DNS server for zone records reveals the hosts and addresses in the domain.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the zone query returns no hosts and matches the nonexistent baseline, showing DNS enumeration does not reveal the zone.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>
+- A zone database variant of DNS enumeration treats each zone as the complete database for a pruned subtree, because enumerating the zone returns every name in that subtree.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when zone enumeration returns no names beyond the baseline single name and matches the nonexistent-zone control, so the zone database was not enumerated. The distinguishing check is the zone name list versus the baseline.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
+- Reverse lookup and zone walking is a variant where DNS PTR and SOA serial observations enumerate hostnames and reveal zone update patterns.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when reverse lookup returns no PTR records for the range and the SOA serial is unchanged across repeated queries, so no hostname enumeration is exposed.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
+- SRV DNS record enumeration is a variant that discloses service hostnames, ports and priorities through SRV record answers for common services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when SRV queries return no records for the enumerated services and a known A query still resolves, so no SRV record enumeration is exposed.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>
+- Wildcard DNS enumeration is a variant where a wildcard record answers for many non-existent subdomains, masking real hostnames behind a single wildcard answer.  _(merged 1 duplicate row(s))_
+  - **Disproof:** Refuted when random non-existent subdomains return NXDOMAIN while a known real subdomain resolves, so no wildcard DNS record is answering for arbitrary names.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>
+
+## Defence bypasses
+
+- The naive double-submit cookie pattern is bypassable by any actor able to write a cookie on the target domain, which a vulnerable sibling subdomain, a DNS takeover, or plaintext-HTTP injection onto a non-__Host- cookie all provide.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The double-submit cookie is signed with a server secret and bound to the session id, is prefixed __Host- so it cannot be overwritten from a sibling or over plaintext HTTP, and the server additionally requires the value in a custom header or form parameter rather than trusting the cookie.
+  - Sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/csrf/bypassing-token-validation>
+
+## Chaining opportunities
+
+- A zone transfer that returns internal hostnames supplies the candidate subdomain list that turns a dangling DNS record into a takeover, because the transfer reveals names that public certificate and archive sources never listed and those names are the ones still pointing at de-provisioned third-party services.  _(merged 1 duplicate row(s))_
+  - **Disproof:** The chain is refuted if the zone transfer is refused or returns nothing beyond the public NS and SOA set, leaving no name the certificate sources missed; or if every transferred name resolves to an active, correctly provisioned service, so nothing is claimable; or if the recovered internal names sit outside the registrable domain and therefore outside any session cookie's Domain scope, making a takeover phishing-only rather than session-affecting. The transfer must produce at least one live dangling record for the chain to end anywhere.
+  - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/>
 
 ## Rejected before you report
 
```

## 2026-12-05 21:04 — 20 diff lines
- items: 50 (supported 25), FP rules 6, chains 1, state mature

```diff
--- dns_enum@current
+++ dns_enum@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 50 items, 21 supported, 6 FP rules, 1 chains
+> evidence: 50 items, 25 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 DNS names hosts and services, so a zone disclosure enumerates the network without touching it.
@@ -31,6 +31,8 @@
 
 ## Techniques (what to change)
 
+- :  _(merged 4 duplicate row(s))_
+  - Sources: <https://crt.sh/> · <https://github.com/UnaPibaGeek/ctfr> · <https://github.com/owasp-amass/amass>
 - A DNS zone enumerates every host in a namespace without touching it, and an AXFR zone transfer returns the entire zone, so one query against a misconfigured server replaces host discovery.  _(merged 1 duplicate row(s))_
   - **Disproof:** If an AXFR request from an unauthorized source is refused, or the server only answers transfers to configured secondaries, then the zone cannot be enumerated this way and discovery requires per-host probing.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
```

## 2026-12-06 02:15 — 22 diff lines
- items: 50 (supported 35), FP rules 6, chains 1, state mature

```diff
--- dns_enum@current
+++ dns_enum@new
@@ -15,7 +15,7 @@
      python -m wks.skillgen -->
 
 > surface `net` · CWE CWE-200 · OWASP —
-> evidence: 50 items, 25 supported, 6 FP rules, 1 chains
+> evidence: 50 items, 35 supported, 6 FP rules, 1 chains
 > maturity: **mature**
 
 DNS names hosts and services, so a zone disclosure enumerates the network without touching it.
@@ -31,8 +31,8 @@
 
 ## Techniques (what to change)
 
-- :  _(merged 4 duplicate row(s))_
-  - Sources: <https://crt.sh/> · <https://github.com/UnaPibaGeek/ctfr> · <https://github.com/owasp-amass/amass>
+- :  _(merged 14 duplicate row(s))_
+  - Sources: <https://crt.sh/> · <https://datatracker.ietf.org/doc/html/rfc6962> · <https://github.com/UnaPibaGeek/ctfr>
 - A DNS zone enumerates every host in a namespace without touching it, and an AXFR zone transfer returns the entire zone, so one query against a misconfigured server replaces host discovery.  _(merged 1 duplicate row(s))_
   - **Disproof:** If an AXFR request from an unauthorized source is refused, or the server only answers transfers to configured secondaries, then the zone cannot be enumerated this way and discovery requires per-host probing.
   - Sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
```
