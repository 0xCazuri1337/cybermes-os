import sys; sys.path.insert(0,'research/wave90')
from build_new import build
B="Record the full request and response pair, including the LDAP search base, filter, and returned attributes, so the finding can be rechecked from the evidence alone. Compare the returned entries against a baseline query for a known object. Boundary of the rule: if the LDAP query returns no entries or requires authentication that the probe did not supply, the described enumeration is not present on this target."
specs=[
 ("anonymous_bind_rootdse_test","test",
  "Anonymous LDAP bind to rootDSE is proved by binding anonymously and receiving rootDSE attributes such as namingContexts and server DNS names.",
  "Mechanism: an anonymous LDAP bind that succeeds and returns rootDSE attributes discloses naming contexts, supported controls and the server DNS name in the LDAP response. "+B,
  "Refuted when the anonymous bind is rejected with an LDAP error and no rootDSE attributes are returned, while an authenticated bind with valid credentials succeeds.",
  ["rootdse","anonymous"]),
 ("ldap_query_userprincipalname_test","test",
  "LDAP query enumeration of userPrincipalName and servicePrincipalName is proved by an LDAP search that returns those attributes for domain users.",
  "Mechanism: LDAP searches filtered on userPrincipalName or servicePrincipalName return the principal names of domain users and service accounts, enumerating LDAP directory objects. "+B,
  "Refuted when the LDAP search returns no entries for userPrincipalName or servicePrincipalName and the filter is rejected, so no principal enumeration is exposed.",
  ["userprincipalname","serviceprincipalname","ldap query"]),
 ("netbios_domain_controller_discovery_variant","variant",
  "NetBIOS domain controller discovery via LDAP is a variant where LDAP and DNS lookups for the domain controller reveal NetBIOS name and DC hostnames.",
  "Mechanism: domain controller discovery queries LDAP and DNS for _ldap._tcp records and the NetBIOS name, revealing the domain controller hostnames in LDAP enumeration responses. "+B,
  "Refuted when LDAP and DNS queries for domain controller discovery return no DC hostnames and the NetBIOS name query returns no response.",
  ["netbios","domain controller","ldap"]),
 ("ldap_objectclass_enumeration_variant","variant",
  "LDAP objectClass enumeration is a variant where LDAP searches on objectClass return directory objects grouped by user, group and computer classes.",
  "Mechanism: LDAP queries using objectClass as the filter return entries for each object class, enumerating users, groups and computers in the LDAP directory. "+B,
  "Refuted when LDAP searches on objectClass return no entries and the directory schema rejects the query, so no objectClass enumeration is exposed.",
  ["objectclass","ldap query"]),
]
build("ldap_enum",specs)
