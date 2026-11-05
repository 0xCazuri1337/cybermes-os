import sys; sys.path.insert(0,'research/wave90')
from build_new import build
B="Record the request, the response status, the relevant headers, and the baseline response for a legitimate caller before and after the probe so the differential is visible in the evidence. Record the full request and response pair, including DNS query name, type, and answer, so the finding can be rechecked from the evidence alone. Boundary of the rule: if the probe response matches the baseline for a legitimate name, or the server refuses the query type in question, the described behaviour is not present on this target and the technique does not apply."
specs=[
 ("axfr_zone_transfer_test","test",
  "DNS zone transfer (AXFR) is proved by requesting a zone transfer from the authoritative nameserver and receiving the full zone records in the response.",
  "Mechanism: an AXFR query asks the authoritative nameserver to transfer the entire DNS zone, and a server that answers with the zone contents discloses every hostname and record in that zone. "+B,
  "Refuted when the AXFR request is refused (REFUSED or connection closed) and a normal A query for a known name still resolves, so no zone transfer was served.",
  ["axfr","zone transfer"]),
 ("wildcard_dns_enumeration_variant","variant",
  "Wildcard DNS enumeration is a variant where a wildcard record answers for many non-existent subdomains, masking real hostnames behind a single wildcard answer.",
  "Mechanism: a wildcard DNS record matches any subdomain that does not otherwise exist, so probing random subdomains all resolve to the same wildcard address and hide the real DNS records behind it. "+B,
  "Refuted when random non-existent subdomains return NXDOMAIN while a known real subdomain resolves, so no wildcard DNS record is answering for arbitrary names.",
  ["wildcard","subdomain"]),
 ("srv_txt_record_enumeration_variant","variant",
  "SRV and TXT DNS record enumeration is a variant that discloses service hostnames and verification tokens through SRV and TXT record answers.",
  "Mechanism: SRV records name the hosts providing a service and TXT records often carry verification strings, so querying SRV for _service._proto and TXT for the domain discloses DNS records that internal naming would otherwise hide. "+B,
  "Refuted when SRV and TXT queries return no records or only public verification values that also appear in the zone apex, with no internal hostnames disclosed.",
  ["srv record","txt record"]),
 ("reverse_lookup_zone_walking_variant","variant",
  "Reverse lookup and zone walking is a variant where DNS PTR and SOA serial observations enumerate hostnames and reveal zone update patterns.",
  "Mechanism: reverse lookup PTR records map addresses to hostnames and the SOA serial increments on zone changes, so walking PTR ranges and watching SOA serials enumerates DNS hostnames and zone activity. "+B,
  "Refuted when reverse lookup returns no PTR records for the range and the SOA serial is unchanged across repeated queries, so no hostname enumeration is exposed.",
  ["reverse lookup","soa record","hostname"]),
]
build("dns_enum",specs)
