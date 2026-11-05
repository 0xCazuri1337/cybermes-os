# Coverage Matrix — Cyber OS


70 bug classes (40 web, 30 network) mapped across `skills/web/`, `skills/network/`, `skills/capabilities/`.

Class location by `class_domain.domain`: `web|api|client|identity|business|infra` → web; `ad|net` → network.

Capability coverage is faceted, so `capabilities/` top-level dirs are facet-groups, NOT 1:1 per class.

| class | domain | loc | capability(facet) | class.md | skill.md | hunt.md | refs | assessment |

|---|---|---|---|---|---|---|---|---|

| ad_acl_abuse | network | network | (facet-group: ad_acl_abuse) | N | N | N | N | N |

| ad_delegation | network | network | (facet-group: ad_delegation) | N | N | N | N | N |

| ad_enumeration | network | network | (facet-group: ad_enumeration) | N | N | N | N | N |

| ad_group_policy | network | network | (facet-group: ad_group_policy) | N | N | N | N | N |

| ad_kerberos | network | network | (facet-group: ad_kerberos) | N | N | N | N | N |

| ad_ldap | network | network | (facet-group: ad_ldap) | N | N | N | N | N |

| ad_ntlm | network | network | (facet-group: ad_ntlm) | N | N | N | N | N |

| ad_trust_abuse | network | network | (facet-group: ad_trust_abuse) | N | N | N | N | N |

| adcs_abuse | network | network | (facet-group: adcs_abuse) | N | N | N | N | N |

| container_escape | network | network | (facet-group: container_escape) | N | N | N | N | N |

| credential_access | network | network | (facet-group: credential_access) | N | N | N | N | N |

| dns_enum | network | network | (facet-group: dns_enum) | N | N | N | N | N |

| exposed_rmm | network | network | (facet-group: exposed_rmm) | N | N | N | N | N |

| exposed_services | network | network | (facet-group: exposed_services) | N | N | N | N | N |

| internal_recon | network | network | (facet-group: internal_recon) | N | N | N | N | N |

| lateral_movement | network | network | (facet-group: lateral_movement) | N | N | N | N | N |

| ldap_enum | network | network | (facet-group: ldap_enum) | N | N | N | N | N |

| linux_privesc | network | network | (facet-group: linux_privesc) | N | N | N | N | N |

| pass_the_hash | network | network | (facet-group: pass_the_hash) | N | N | N | N | N |

| password_attacks | network | network | (facet-group: password_attacks) | N | N | N | N | N |

| rdp | network | network | (facet-group: rdp) | N | N | N | N | N |

| segmentation_analysis | network | network | (facet-group: segmentation_analysis) | N | N | N | N | N |

| service_enumeration | network | network | (facet-group: service_enumeration) | N | N | N | N | N |

| service_enumeration_detail | network | network | (facet-group: service_enumeration_detail) | N | N | N | N | N |

| smb | network | network | (facet-group: smb) | N | N | N | N | N |

| tunneling_pivoting | network | network | (facet-group: tunneling_pivoting) | N | N | N | N | N |

| windows_privesc_hijack | network | network | (facet-group: windows_privesc_hijack) | N | N | N | N | N |

| windows_privesc_service | network | network | (facet-group: windows_privesc_service) | N | N | N | N | N |

| windows_privesc_token | network | network | (facet-group: windows_privesc_token) | N | N | N | N | N |

| winrm | network | network | (facet-group: winrm) | N | N | N | N | N |

| api_trust | web | web | (facet-group: api_trust) | Y | Y | Y | Y | N |

| authn | web | web | identity|authentication | Y | Y | Y | Y | N |

| authz | web | web | identity|authorization | Y | Y | Y | Y | N |

| bizlogic | web | web | (facet-group: bizlogic) | Y | Y | Y | Y | N |

| cache_deception | web | web | (facet-group: cache_deception) | Y | Y | Y | Y | N |

| cache_poisoning | web | web | (facet-group: cache_poisoning) | Y | Y | Y | Y | N |

| clickjacking | web | web | (facet-group: clickjacking) | Y | Y | Y | Y | N |

| cmd | web | web | (facet-group: cmd) | Y | Y | Y | Y | N |

| cors | web | web | api|cors | Y | Y | Y | Y | N |

| crlf | web | web | (facet-group: crlf) | Y | Y | Y | Y | N |

| csrf | web | web | api|csrf | Y | Y | Y | Y | N |

| deser | web | web | (facet-group: deser) | Y | Y | Y | Y | N |

| eol_software | web | web | (facet-group: eol_software) | Y | Y | Y | Y | N |

| file_upload | web | web | (facet-group: file_upload) | Y | Y | Y | Y | N |

| graphql | web | web | (facet-group: graphql) | Y | Y | Y | Y | N |

| host_header | web | web | api|host-header | Y | Y | Y | Y | N |

| idor | web | web | (facet-group: idor) | Y | Y | Y | Y | N |

| info_disclosure | web | web | (facet-group: info_disclosure) | Y | Y | Y | Y | N |

| jwt | web | web | identity|jwt | Y | Y | Y | Y | N |

| ldap | web | web | (facet-group: ldap) | Y | Y | Y | Y | N |

| mass_assign | web | web | (facet-group: mass_assign) | Y | Y | Y | Y | N |

| misconfig | web | web | (facet-group: misconfig) | Y | Y | Y | Y | N |

| nosql | web | web | (see facet-group) | Y | Y | Y | Y | N |

| oauth | web | web | identity|oauth | Y | Y | Y | Y | N |

| open_redirect | web | web | (facet-group: open_redirect) | Y | Y | Y | Y | N |

| otp | web | web | (facet-group: otp) | Y | Y | Y | Y | N |

| path_traversal | web | web | (facet-group: path_traversal) | Y | Y | Y | Y | N |

| prototype_pollution | web | web | (facet-group: prototype_pollution) | Y | Y | Y | Y | N |

| race | web | web | (facet-group: race) | Y | Y | Y | Y | N |

| rate_limit | web | web | (facet-group: rate_limit) | Y | Y | Y | Y | N |

| session | web | web | (facet-group: session) | Y | Y | Y | Y | N |

| smuggling | web | web | (facet-group: smuggling) | Y | Y | Y | Y | N |

| sqli | web | web | api|sqli | Y | Y | Y | Y | N |

| ssrf | web | web | api|ssrf | Y | Y | Y | Y | N |

| ssti | web | web | api|ssti | Y | Y | Y | Y | N |

| subdomain_takeover | web | web | (facet-group: subdomain_takeover) | Y | Y | Y | Y | N |

| supply_chain | web | web | (facet-group: supply_chain) | Y | Y | Y | Y | N |

| websocket | web | web | (facet-group: websocket) | Y | Y | Y | Y | N |

| xss | web | web | client|xss | Y | Y | Y | Y | N |

| xxe | web | web | (facet-group: xxe) | Y | Y | Y | Y | N |


## Counts

- web classes: 40

- network classes: 0

- web dir files: {'md': 390, 'py': 0, 'json': 0}

- network dir files: {'md': 213, 'py': 0, 'json': 0}

- capabilities dir files: {'md': 1287, 'py': 423, 'json': 36}

- class_domain rows: 70 (all 70 bug_class ids mapped; zero missing, zero domain='-')
