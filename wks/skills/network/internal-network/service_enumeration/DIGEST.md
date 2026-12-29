<!-- GENERATED from db/wks.db — do not edit -->
# Service Enumeration and Fingerprinting

> surface: `net` · CWE: CWE-200 · OWASP: —
> maturity: **researching** — 14 items, 14 supported, 0 FP rules, 0 chains

A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.

**Aliases:** service enumeration, banner grabbing, service fingerprinting, version detection, fingerprinting

## Technique

- **Service Version Detection: identify exact service versions and configurations via banner grabbing and protocol-specific probes**  
  `high_confidence` · score 0.945 · disproved by: Minimize banner info, custom banners, ServerTokens Off, honeypots, connection rate limiting
  sources: <local://amap> · <local://banner-grabbing> · <local://nmap-service-detection> · <local://smb-fingerprinting> · <local://ssl-cert-analysis>
- **Authentication Enumeration: identify authentication mechanisms, user accounts, and credential policies via service-specific protocols**  
  `high_confidence` · score 0.89 · disproved by: Disable null sessions, restrict LDAP anonymous bind, enable Kerberos pre-auth, strong SNMP community strings, disable user enumeration
  sources: <local://asrep-roasting> · <local://kerberoasting> · <local://ldap-anon-bind> · <local://smb-null-sessions> · <local://ssh-user-enum>
- **Cloud Metadata Service Enumeration: query instance metadata services (IMDS) for credentials, roles, and network configuration**  
  `high_confidence` · score 0.89 · disproved by: Enforce IMDSv2, disable metadata service, restrict with IAM policies, network policies, metadata proxy, WAF SSRF rules
  sources: <local://aws-imdsv2> · <local://azure-imds> · <local://gcp-metadata> · <local://k8s-service-account> · <local://ssrf-metadata>
- **Protocol Fingerprinting: identify service implementations by analyzing protocol behavior anomalies and response patterns**  
  `high_confidence` · score 0.8815 · disproved by: Traffic normalization, protocol compliance hardening, randomized responses, WAF/IPS with protocol validation
  sources: <local://dns-fingerprinting> · <local://http-fingerprinting> · <local://ja3-tls> · <local://nmap-os-detection> · <local://p0f-passive>
- **Port Scanning: discover open ports and services via TCP SYN, connect, UDP, and stealth scans to map attack surface**  
  `high_confidence` · score 0.8625 · disproved by: Host firewalls, port knocking, rate limiting, network segmentation, honeypots
  sources: <local://masscan> · <local://nmap-port-scanning> · <local://rustscan> · <local://tcp-syn-scan> · <local://udp-scanning>
- **Service Vulnerability Scanning: automated detection of known vulnerabilities in discovered services using signature-based and behavioral checks**  
  `high_confidence` · score 0.8625 · disproved by: WAF/IPS with evasion detection, rate limiting, credential rotation, patch management, network segmentation
  sources: <local://bluekeep-detection> · <local://cis-benchmarks> · <local://eternalblue-detection> · <local://nmap-nse-vuln> · <local://nuclei-templates> · <local://smbghost-detection>
- **Banner Grabbing: retrieve service version and configuration information from open ports via protocol-specific handshakes**  
  `high_confidence` · score 0.854 · disproved by: Banner obfuscation (ServerTokens Prod, ServerSignature Off), custom banners, honeypots, connection rate limiting
  sources: <local://http-server-header> · <local://nmap-service-detection> · <local://owasp-fingerprinting> · <local://rfc4251-ssh> · <local://smb-fingerprinting>
- **Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement and privilege escalation**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, EDR monitoring, network segmentation, least privilege
  sources: <local://bloodhound> · <local://mimikatz> · <local://powerview> · <local://rubeus> · <local://seatbelt>
- **Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement**  
  `high_confidence` · score 0.835 · disproved by: Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, monitoring for enumeration tools
  sources: <local://bloodhound> · <local://mimikatz> · <local://powerview> · <local://rubeus> · <local://seatbelt>
- **SMB Enumeration: enumerate shares, users, groups, policies, and domain information via SMB/RPC**  
  `high_confidence` · score 0.835 · disproved by: RestrictAnonymous=2, restrict RPC, SMB signing, disable SMBv1, strong passwords, account lockout, monitor auth events
  sources: <local://crackmapexec> · <local://enum4linux-ng> · <local://null-session-restrict> · <local://rpcclient> · <local://smb-signing>
- **SNMP Enumeration: extract system information, user accounts, network interfaces, and configuration via SNMP community strings**  
  `high_confidence` · score 0.8265 · disproved by: SNMPv3 authPriv only, strong community strings, restrict via ACL/VACM, disable if unused
  sources: <local://onesixtyone> · <local://snmp-enum> · <local://snmpv3-security> · <local://vacm-access-control> · <local://windows-snmp-oids>
- **LDAP Enumeration: query directory services for users, groups, computers, trusts, and password policies**  
  `high_confidence` · score 0.799 · disproved by: Disable anonymous bind, restrict LDAP access, LDAP signing, channel binding, monitor anomalous queries
  sources: <local://bloodhound-ldap> · <local://ldap-anon-bind> · <local://ldap-signing> · <local://ldapdomaindump> · <local://windapsearch>
- **RDP Enumeration: identify RDP configuration, security settings, and exposed credentials via RDP protocol**  
  `high_confidence` · score 0.799 · disproved by: Enable NLA, restrict RDP via firewall/VPN, disable if unused, strong passwords, MFA, RD Gateway, patch vulnerabilities
  sources: <local://bluekeep-detection> · <local://dejablue> · <local://nmap-rdp-scripts> · <local://rd-gateway> · <local://rdp-nla>
- **SSL/TLS Analysis: analyze certificate details, cipher suites, protocol versions, and configuration weaknesses**  
  `high_confidence` · score 0.799 · disproved by: TLS 1.2+, strong ciphers, HSTS, certificate pinning, OCSP stapling, short validity, automated renewal
  sources: <local://certificate-transparency> · <local://heartbleed> · <local://hsts> · <local://sslyze> · <local://testssl-sh>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
