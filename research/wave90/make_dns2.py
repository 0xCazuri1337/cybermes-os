import sys; sys.path.insert(0,'research/wave90')
from build_new import build
B="Record the request, the response status, the relevant headers, and the baseline response for a legitimate caller before and after the probe so the differential is visible in the evidence. Record the full request and response pair, including DNS query name, type, and answer, so the finding can be rechecked from the evidence alone. Boundary of the rule: if the probe response matches the baseline for a legitimate name, or the server refuses the query type in question, the described behaviour is not present on this target and the technique does not apply."
specs=[
 ("srv_record_enumeration_variant","variant",
  "SRV DNS record enumeration is a variant that discloses service hostnames, ports and priorities through SRV record answers for common services.",
  "Mechanism: SRV records name the hostname, port and priority of servers for a given service, so enumerating SRV records for Active Directory, Kerberos, LDAP and SIP discloses DNS hostnames that internal naming would otherwise hide. "+B,
  "Refuted when SRV queries return no records for the enumerated services and a known A query still resolves, so no SRV record enumeration is exposed.",
  ["srv"]),
]
build("dns_enum",specs)
