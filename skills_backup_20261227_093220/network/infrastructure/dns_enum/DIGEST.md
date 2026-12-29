<!-- GENERATED from db/wks.db — do not edit -->
# DNS Enumeration

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **mature** — 50 items, 35 supported, 6 FP rules, 1 chains

DNS names hosts and services, so a zone disclosure enumerates the network without touching it.

**Aliases:** dns enumeration, zone transfer, axfr, dns zone, zone walking, ad integrated dns, srv record, dns records

## Prerequisite

- **A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the correct behaviour.**  
  `high_confidence` · score 0.9025 · disproved by: The claim is wrong, and a refused or silent AXFR is not a clean configuration, if the transfer succeeds from a nameserver that is not in the zone's declared secondary set, or if a secondaries-permitted ACL is missing so any address can pull the whole zone. Success from a non-secondary address is the disproof for the expectation claim; but note that refusal from a genuinely non-secondary server does prove the zone is closed for that host, so the expectation still holds there.
  sources: <https://academy.hackthebox.com/catalogue/paths> · <https://www.rfc-editor.org/rfc/rfc1912.html>

## Technique

- **A negative answer from a DNSSEC-signed zone that uses NSEC rather than NSEC3 carries the next existing owner name in its authority section, so an anonymous client can follow that chain and walk the whole zone without an AXFR.**  
  `high_confidence` · score 0.964 · disproved by: Wrong if the zone publishes NSEC3 rather than NSEC, because the owner and next-owner names are salted hashes and no plaintext successor is returned to follow; equally wrong if minimally covering NSEC records are served, since the span then brackets only the queried label and nothing else is disclosed. Also wrong if the authority section of the negative response is empty, which is the unsigned or opt-out case where one name is never linked to the next. A walk that terminates after a single query, or that returns only names already obtainable from NS, SOA, MX and service-record queries, reveals nothing the public surface did not already publish.
  sources: <https://www.rfc-editor.org/rfc/rfc4034.html> · <https://blog.apnic.net/2023/01/17/subdomain-enumeration-with-dnssec/> · <https://svn.nmap.org/nmap/scripts/dns-nsec-enum.nse>
- **A DNS zone enumerates every host in a namespace without touching it, and an AXFR zone transfer returns the entire zone, so one query against a misconfigured server replaces host discovery.**  
  `high_confidence` · score 0.8935 · disproved by: If an AXFR request from an unauthorized source is refused, or the server only answers transfers to configured secondaries, then the zone cannot be enumerated this way and discovery requires per-host probing.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
- **The value of a zone transfer is proportional to what the zone's NS and SOA records already imply, so enumerate those records first to size the transfer, then use the transfer to recover only the names those records never exposed.**  
  `high_confidence` · score 0.8575 · disproved by: The claim is wrong, and the transfer added no enumeration value, if every record it returned was already obtainable from NS, SOA, MX, TXT and service-record queries against the public zone, so no name was concealed by the refusal to transfer; or the transfer returned only the SOA and a single NS RRset matching the authoritative set. In that case the correct finding is a closed zone, not a disclosure, and the enumeration value of the attempt is nil.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
- **Zone transfer or a misconfigured DNS service reveals the internal host inventory that no port scan would expose.**  
  `high_confidence` · score 0.8215 · disproved by: Refuted when the authoritative server refuses AXFR and out-of-zone queries, so the internal inventory is never returned.
  sources: <https://attack.mitre.org/techniques/T1016/001/> · <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/Esther7171/HackTheBox-Writeups-Walkthroughs/main/Write-ups/Academy/02.%20Information%20Gathering/10b.%20DNS%20Enumeration%20Python/DNS%20Enumeration%20Using%20Python.md>
- **: **  
  `supported` · score 0.6165
  sources: <https://crt.sh/> · <https://datatracker.ietf.org/doc/html/rfc6962> · <https://github.com/UnaPibaGeek/ctfr> · <https://sslmate.com/certspotter/> · <https://www.chromium.org/Home/chromium-security/certificate-transparency/ct-policy/>
- **: **  
  `supported` · score 0.6165
  sources: <https://arxiv.org/abs/1906.01432> · <https://github.com/corelight/zeek-dga> · <https://github.com/sergiosm/dga-domains> · <https://umbrella.cisco.com/blog/dga-detection> · <https://www.microsoft.com/en-us/security/blog/2017/03/27/necurs-dga/>
- **: **  
  `supported` · score 0.6165
  sources: <https://crt.sh/> · <https://github.com/UnaPibaGeek/ctfr> · <https://github.com/owasp-amass/amass> · <https://github.com/projectdiscovery/subfinder> · <https://sslmate.com/certspotter/>
- **: **  
  `supported` · score 0.6165
  sources: <https://blog.talosintelligence.com/2019/04/seaturtle.html> · <https://dnsviz.net/> · <https://www.cisa.gov/sites/default/files/publications/dns-hijacking_508.pdf> · <https://www.doxpara.com/> · <https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/owasp-amass/amass> · <https://securitytrails.com/> · <https://www.circl.lu/services/passive-dns/> · <https://www.farsightsecurity.com/solutions/dnsdb/> · <https://www.virustotal.com/gui/home/upload>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/haccer/subjack> · <https://github.com/lukasjanoska/subzy> · <https://github.com/projectdiscovery/nuclei-templates/tree/main/http/takeovers> · <https://hackerone.com/hacktivity?querystring=subdomain%20takeover> · <https://www.cisa.gov/sites/default/files/publications/subdomain-takeover_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://code.kryo.se/iodine/> · <https://docs.zeek.org/en/current/scripts/base/protocols/dns/main.zeek.html> · <https://github.com/iagox86/dnscat2> · <https://github.com/rbsec/dnsscan> · <https://www.cisa.gov/sites/default/files/publications/dns-tunneling_508.pdf>
- **: **  
  `supported` · score 0.6165
  sources: <https://datatracker.ietf.org/doc/html/rfc5936> · <https://github.com/darkoperator/dnsrecon> · <https://github.com/fwaeytens/dnsenum> · <https://www.icann.org/resources/pages/dns-security-2012-02-25-en> · <https://www.man7.org/linux/man-pages/man1/dig.1.html>
- **: **  
  `supported` · score 0.6165
  sources: <https://datatracker.ietf.org/doc/html/rfc4034> · <https://datatracker.ietf.org/doc/html/rfc4470> · <https://datatracker.ietf.org/doc/html/rfc5155> · <https://github.com/darkoperator/dnsrecon> · <https://github.com/gnod/nsec3walker>
- **: **  
  `supported` · score 0.6165
  sources: <https://github.com/darkoperator/dnsrecon> · <https://github.com/venlust/nsec3walker> · <https://tools.ietf.org/html/rfc5155> · <https://www.icann.org/en/system/files/files/dnssec-zone-enumeration-28feb14-en.pdf> · <https://www.nlnetlabs.nl/projects/ldns/>
- **: **  
  `supported` · score 0.6165
  sources: <https://datatracker.ietf.org/doc/html/rfc5507> · <https://github.com/zeek/zeek/tree/master/scripts/base/protocols/dns> · <https://www.circl.lu/services/passive-dns/> · <https://www.farsightsecurity.com/solutions/dnsdb/> · <https://www.microsoft.com/en-us/security/blog/2009/02/12/conficker-fast-flux/>
- **: **  
  `supported` · score 0.6165
  sources: <https://community.riskiq.com/passivetotal/> · <https://datatracker.ietf.org/doc/html/rfc7872> · <https://github.com/CIRCL/pdns> · <https://www.circl.lu/services/passive-dns/> · <https://www.farsightsecurity.com/solutions/dnsdb/>
- **: **  
  `supported` · score 0.6165
  sources: <https://datatracker.ietf.org/doc/html/rfc2782> · <https://github.com/darkoperator/dnsrecon> · <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2012-R2-and-2012/dd197481(v=ws.11)> · <https://nmap.org/nsedoc/scripts/dns-srv-enum.html> · <https://www.isc.org/bind/>
- **: **  
  `supported` · score 0.6165
  sources: <https://csrc.nist.gov/publications/detail/sp/800-81-2/final> · <https://datatracker.ietf.org/doc/html/rfc5936> · <https://github.com/darkoperator/dnsrecon> · <https://github.com/fwaeytens/dnsenum> · <https://www.cisa.gov/sites/default/files/publications/dns-security_508.pdf>

## Test

- **A wildcard DNS record synthesises an answer for every name under its owner, so a subdomain bruteforce returns a hit for every candidate and the wildcard payload must be probed and subtracted before any discovered hostname is believed.**  
  `high_confidence` · score 0.964 · disproved by: Not a finding when a randomly generated label under the parent comes back NXDOMAIN from every authoritative nameserver, because nothing is being synthesised and the candidate list needs no subtraction at all; likewise not a finding when the parent answers non-existent names with a distinct per-name address, since address-set subtraction then removes nothing and the surviving names are still fabrications. Reject too when the repeated address is shared hosting rather than a catch-all, where unrelated real names coincidentally share one address, and when the candidate was never resolved against the target's own authoritative server at all but taken from a passive certificate or archive list, which is passive discovery and not this test.
  sources: <https://www.rfc-editor.org/rfc/rfc1034.html> · <https://unit42.paloaltonetworks.com/wildcard-dns-abuse/> · <https://digi.ninja/blog/dns_wildcard_recon.php>
- **Querying an authoritative nameserver directly and inspecting the authority section of a negative response proves DNS enumeration when the negative reply lists other records.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when a query for an unlisted name returns an authority section identical to the random-name control with no extra records, so enumeration did not occur. The distinguishing check is the authority section for the unlisted name versus the baseline.
  sources: <https://attack.mitre.org/techniques/T1016/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
- **DNS zone transfer (AXFR) is proved by requesting a zone transfer from the authoritative nameserver and receiving the full zone records in the response.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the AXFR request is refused (REFUSED or connection closed) and a normal A query for a known name still resolves, so no zone transfer was served.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>

## Validation

- **A recursive resolver that walks the hierarchy when further lookup is required proves DNS enumeration control when the resolver path differs from an authoritative query.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the recursive resolver returns the same answer path as the authoritative query and the response matches the baseline, so the resolver did not change the walk. The distinguishing check is the resolver response versus the authoritative baseline.
  sources: <https://attack.mitre.org/techniques/T1016/001/> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
- **A zone-transfer disclosure is validated only by showing a full multi-record answer whose SOA serial is current and whose names exceed the public NS/SOA/MX set, because an empty or serial-stale answer is a replica, not a disclosure.**  
  `high_confidence` · score 0.8935 · disproved by: The validation fails, and the transfer is not a disclosure, if the returned SOA serial is older than the publicly queryable serial (stale replica); the answer contains the SOA but no additional owner names; every returned record was already obtainable through normal public queries; or the transfer succeeded only from an address inside the declared secondary set, which is the designed replication path rather than an exposure. A current serial plus at least one name absent from the public set is what the finding requires.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://www.rfc-editor.org/rfc/rfc1912.html>
- **A refused DNS zone transfer proves the zone is not AXFR-open, not that no records were retrieved; enumeration evidence requires a returned record set from the transfer, an NSEC walk, or a secondary resolver.**  
  `high_confidence` · score 0.869 · disproved by: The transfer or an equivalent anonymous read returns an actual record set beyond SOA and NS, or an NSEC chain yields NXDOMAIN proofs for names that resolve elsewhere, showing records were retrieved without authentication.
  sources: <https://www.talosintelligence.com/vulnerability_reports/TALOS-2019-0851> · <https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/>

## Fp Rule

- **Reject a dns_enum finding until it is distinguished from the adjacent behaviour this class also covers. "A zone transfer that returns internal hostnames supplies the candidate subdomain list that turns a dangling DNS record into a takeover, because the transfer reveals names that public certificate and archive sources never listed and those..." and "A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the..." share a surface and a symptom, so a response that matches the first is not evidence for it while the second remains possible.**  
  `high_confidence` · score 0.9125 · disproved by: This rule is wrong if a controlled test shows the two behaviours can never co-occur on the same surface, or if the corpus entry for "A zone-transfer attempt is only an unexpected probe when the target na" is out of date. In that case this class needs its false-positive guidance rewritten rather than deleted.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top> · <https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/>
- **An AXFR refused by every authoritative nameserver, returning REFUSED or NOTAUTH with an SOA in the authority section, is a closed zone and not a DNS disclosure, provided the same refusal is observed from an address outside the declared secondary set.**  
  `high_confidence` · score 0.869 · disproved by: The rule is wrong, and the zone is exposed, if any authoritative nameserver returns a full RRsets transfer to an address outside its declared secondary set; if the response is a truncated or partial transfer (SOA plus a subset of records) rather than a clean refusal; if the SOA serial in the refusal differs from the publicly queryable serial, indicating the authority is serving different data than the public view; or if a secondaries-permitted ACL is absent and any source address is served. A partial answer is a leak, not a closure.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths>

## Evidence

- **A convincing observation for this class is: Adjacent behaviour that produces the same observable result: A zone-transfer attempt is only an unexpected probe when the target nameservers are not meant to serve secondaries; where the SOA declares real secondary nameservers, an AXFR request is the designed replication path and its refusal is the...**  
  `high_confidence` · score 0.885 · disproved by: Not evidence when the observable cannot be produced at all -- blind, server-side-only, or identical-in-every-case behaviour leaves nothing to show. The originating rule (dns_enum.fp_rule.auto.derived) states the full boundary.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top> · <https://www.rfc-editor.org/rfc/rfc1912.html>

## Variant

- **A zone database variant of DNS enumeration treats each zone as the complete database for a pruned subtree, because enumerating the zone returns every name in that subtree.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when zone enumeration returns no names beyond the baseline single name and matches the nonexistent-zone control, so the zone database was not enumerated. The distinguishing check is the zone name list versus the baseline.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
- **A DNS enumeration variant maps computer names to IP addresses through DNS, so querying the DNS server for zone records reveals the hosts and addresses in the domain.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when the changed request returns the same response as the baseline for an object the caller owns, or when a second account replaying the same payload receives a denial, so the zone query returns no hosts and matches the nonexistent baseline, showing DNS enumeration does not reveal the zone.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>
- **Reverse lookup and zone walking is a variant where DNS PTR and SOA serial observations enumerate hostnames and reveal zone update patterns.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when reverse lookup returns no PTR records for the range and the SOA serial is unchanged across repeated queries, so no hostname enumeration is exposed.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://raw.githubusercontent.com/HackTricks-wiki/hacktricks/master/src/network-services-pentesting/pentesting-dns.md>
- **SRV DNS record enumeration is a variant that discloses service hostnames, ports and priorities through SRV record answers for common services.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when SRV queries return no records for the enumerated services and a known A query still resolves, so no SRV record enumeration is exposed.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>
- **Wildcard DNS enumeration is a variant where a wildcard record answers for many non-existent subdomains, masking real hostnames behind a single wildcard answer.**  
  `high_confidence` · score 0.924 · disproved by: Refuted when random non-existent subdomains return NXDOMAIN while a known real subdomain resolves, so no wildcard DNS record is answering for arbitrary names.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-top>

## Bypass

- **The naive double-submit cookie pattern is bypassable by any actor able to write a cookie on the target domain, which a vulnerable sibling subdomain, a DNS takeover, or plaintext-HTTP injection onto a non-__Host- cookie all provide.**  
  `high_confidence` · score 0.784 · disproved by: The double-submit cookie is signed with a server secret and bound to the session id, is prefixed __Host- so it cannot be overwritten from a sibling or over plaintext HTTP, and the server additionally requires the value in a custom header or form parameter rather than trusting the cookie.
  sources: <https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html> · <https://portswigger.net/web-security/csrf/bypassing-token-validation>

## Chain Link

- **A zone transfer that returns internal hostnames supplies the candidate subdomain list that turns a dangling DNS record into a takeover, because the transfer reveals names that public certificate and archive sources never listed and those names are the ones still pointing at de-provisioned third-party services.**  
  `high_confidence` · score 0.8935 · disproved by: The chain is refuted if the zone transfer is refused or returns nothing beyond the public NS and SOA set, leaving no name the certificate sources missed; or if every transferred name resolves to an active, correctly provisioned service, so nothing is claimable; or if the recovered internal names sit outside the registrable domain and therefore outside any session cookie's Domain scope, making a takeover phishing-only rather than session-affecting. The transfer must produce at least one live dangling record for the chain to end anywhere.
  sources: <https://www.rfc-editor.org/rfc/rfc1035.html> · <https://academy.hackthebox.com/catalogue/paths> · <https://www.helpnetsecurity.com/2025/02/03/baddns-open-source-tool-check-domain-subdomain-takeover/>

## False-positive rules

- **Hypothesis:** A DNS server that answers queries proves zone enumeration is possible
  - **Invalidated by:** the zone transfer was refused and only ordinary lookups were answered, so the zone could not be enumerated
  - **Rule:** a DNS server answering queries is not zone exposure; require a zone transfer or equivalent enumeration to actually succeed

- **Hypothesis:** Subdomain names in a certificate prove subdomain enumeration
  - **Invalidated by:** none of the certificate names resolved and the DNS server returned no records for them, so enumeration produced no live subdomains
  - **Rule:** names in a certificate are not live enumeration; require the DNS server to actually resolve the claimed subdomains

- **Hypothesis:** An AXFR refused by every authoritative nameserver, returning REFUSED or NOTAUTH with an SOA in the authority section, is a closed zone and not a DNS disclosure, provided the same refusal is observed from an address outside the declared secondary set.
  - **Invalidated by:** The rule is wrong, and the zone is exposed, if any authoritative nameserver returns a full RRsets transfer to an address outside its declared secondary set; if the response is a truncated or partial transfer (SOA plus a subset of records) rather than a clean refusal; if the SOA serial in the refusal differs from the publicly queryable serial, indicating the authority is serving different data than the public view; or if a secondaries-permitted ACL is absent and any source address is served. A partial answer is a leak, not a closure.
  - **Rule:** An AXFR refused by every authoritative nameserver, returning REFUSED or NOTAUTH with an SOA in the authority section, is a closed zone and not a DNS disclosure, provided the same refusal is observed from an address outside the declared secondary set.

- **Hypothesis:** An SOA record in the answer proves zone enumeration is possible
  - **Invalidated by:** the transfer returned REFUSED with the public SOA and no zone records, identical to the plain query, so no enumeration occurred
  - **Rule:** an SOA in a refusal is the published zone metadata, not enumeration; require zone records beyond the public SOA before reporting DNS enumeration
