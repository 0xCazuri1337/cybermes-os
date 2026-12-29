# Methodology — Service Enumeration and Fingerprinting

> Derived from 14 verified items. Regenerate with `python -m wks.methodgen --class service_enumeration --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** A service's announcement identifies its implementation and often its version, which selects the technique that applies to it.

**References.** CWE-200

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**Service Version Detection: identify exact service versions and configurations via banner grabbing and protocol-specific probes**

Service version detection determines exact software versions for vulnerability correlation. Techniques: (1) Banner grabbing: read initial service response (SSH-2.0-OpenSSH_8.9, 220 vsftpd 3.0.3); (2) Protocol probes: send protocol-specific requests (HTTP GET, SMTP EHLO, SNMP GET); (3) SSL/TLS certificates: extract version from certificate fields; (4) RPC endpoint mapper: query RPC services for version info; (5) SMB dialect negotiation: reveals Windows version; (6) NTP monlist: reveals NTP version and peers; (7) DNS version.bind: CHAOS TXT query for BIND version. Tools: nmap -sV, amap, banner-grab scripts, custom probes. Intensity levels: --version-intensity 0-9 (probe count). Bypass: banner obfuscation (ServerTokens Prod), custom banners, honeypots with fake versions. Detection: monitor for sequential probes to same port, unusual protocol sequences, version probe signatures. Mitigation: minimize banner info, custom banners, ServerTokens Off, honeypots, connection rate limiting.

- *Disproof:* Minimize banner info, custom banners, ServerTokens Off, honeypots, connection rate limiting
- *Evidence:* high_confidence — [amap](local://amap); [banner-grabbing](local://banner-grabbing); [nmap-service-detection](local://nmap-service-detection)

**Authentication Enumeration: identify authentication mechanisms, user accounts, and credential policies via service-specific protocols**

Authentication enumeration discovers auth mechanisms and valid accounts. Techniques: (1) SMB: null sessions (IPC$), enum4linux, rpcclient for user/group enumeration; (2) LDAP: anonymous bind, search for users/groups, password policy attributes (lockoutDuration, maxPwdAge); (3) Kerberos: AS-REQ roasting (GetNPUsers.py), kerberoasting (GetUserSPNs.py), AS-REP roasting; (4) SNMP: community string brute force, walk OID 1.3.6.1.4.1.77.1.2.25 for user accounts; (5) FTP: anonymous login, USER enumeration via response timing; (6) SSH: username enumeration via auth timing (CVE-2018-15473), keyboard-interactive prompts; (7) HTTP: login form analysis, password reset enumeration, API auth endpoints; (8) RDP: NLA vs standard auth, credential validation timing; (9) MSSQL: xp_logininfo, SUSER_SNAME enumeration; (10) Oracle: DEFAULT_PROFILE, DBA_USERS via SQL injection. Tools: enum4linux-ng, kerbrute, GetNPUsers.py, GetUserSPNs.py, snmpwalk, nmap scripts (smb-enum-users, ldap-search). Mitigation: disable null sessions, restrict LDAP anonymous bind, enable Kerberos pre-auth, strong SNMP community strings, disable user enumeration in SSH/Http.

- *Disproof:* Disable null sessions, restrict LDAP anonymous bind, enable Kerberos pre-auth, strong SNMP community strings, disable user enumeration
- *Evidence:* high_confidence — [asrep-roasting](local://asrep-roasting); [kerberoasting](local://kerberoasting); [ldap-anon-bind](local://ldap-anon-bind)

**Cloud Metadata Service Enumeration: query instance metadata services (IMDS) for credentials, roles, and network configuration**

Cloud metadata services expose instance identity, credentials, and configuration. Attack vectors: (1) AWS IMDSv1: curl http://169.254.169.254/latest/meta-data/iam/security-credentials/ for IAM role credentials; (2) AWS IMDSv2: requires PUT token then GET, but still accessible from instance; (3) Azure IMDS: curl -H Metadata:true http://169.254.169.254/metadata/instance?api-version=2021-02-01 for managed identity tokens; (4) GCP Metadata: curl -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token; (5) DigitalOcean: curl http://169.254.169.254/metadata/v1.json; (6) Vultr: curl http://169.254.169.254/v1/instanceid; (7) Kubernetes: service account tokens at /var/run/secrets/kubernetes.io/serviceaccount/token. Exploitation: SSRF to metadata endpoints, container escape to host metadata, instance profile assumption. Tools: cloud-enum, Pacu, ScoutSuite, Prowler, custom SSRF payloads. Mitigation: enforce IMDSv2 (AWS), disable metadata service if unused, restrict IMDS with IAM policies, network policies for pods, metadata proxy, WAF rules for SSRF.

- *Disproof:* Enforce IMDSv2, disable metadata service, restrict with IAM policies, network policies, metadata proxy, WAF SSRF rules
- *Evidence:* high_confidence — [aws-imdsv2](local://aws-imdsv2); [azure-imds](local://azure-imds); [gcp-metadata](local://gcp-metadata)

**Protocol Fingerprinting: identify service implementations by analyzing protocol behavior anomalies and response patterns**

Protocol fingerprinting goes beyond banners to identify services by behavioral characteristics. Techniques: (1) TCP/IP stack fingerprinting: nmap -O analyzes RST/FIN/ACK responses, window sizes, options ordering; (2) HTTP fingerprinting: request ordering, header case sensitivity, error page content, cookie handling; (3) TLS fingerprinting: JA3/JA3S client/server hello analysis (cipher suites, extensions, curves); (4) DNS fingerprinting: response format, recursion behavior, EDNS0 support, wildcard handling; (5) SMB fingerprinting: dialect negotiation, capability bits, transaction responses; (6) RDP fingerprinting: security protocol selection, channel setup, certificate properties. Tools: nmap -O, p0f, JA3, httprint, tlssled, dnsrecon. Bypass: traffic normalization, protocol compliance hardening, randomized responses. Detection: monitor for non-standard protocol sequences, repeated malformed requests.

- *Disproof:* Traffic normalization, protocol compliance hardening, randomized responses, WAF/IPS with protocol validation
- *Evidence:* high_confidence — [dns-fingerprinting](local://dns-fingerprinting); [http-fingerprinting](local://http-fingerprinting); [ja3-tls](local://ja3-tls)

**Port Scanning: discover open ports and services via TCP SYN, connect, UDP, and stealth scans to map attack surface**

Port scanning identifies open ports and running services on target hosts. Techniques: (1) TCP SYN scan (-sS): half-open, stealthy, default nmap; (2) TCP Connect scan (-sT): full three-way handshake, no raw sockets needed; (3) UDP scan (-sU): discovers UDP services (DNS, SNMP, DHCP); (4) FIN/NULL/Xmas scans (-sF/-sN/-sX): stealthy, bypass some stateless firewalls; (5) ACK scan (-sA): maps firewall rulesets; (6) Idle/Zombie scan (-sI): spoofed source via idle host; (7) Service version detection (-sV): banner grabbing + probes; (8) OS detection (-O): TCP/IP stack fingerprinting. Optimization: timing templates (-T0 to -T5), host discovery (-sn, -PS/-PA/-PU), port specification (-p-, -p1-1000). Tools: nmap, masscan, zmap, rustscan, naabu. Evasion: fragmentation (-f), decoys (-D), source port (--source-port), data length (--data-length), TTL (--ttl). Detection: IDS/IPS alerts, connection rate anomalies, SYN flood detection. Mitigation: host firewalls, port knocking, rate limiting, network segmentation, honeypots.

- *Disproof:* Host firewalls, port knocking, rate limiting, network segmentation, honeypots
- *Evidence:* high_confidence — [masscan](local://masscan); [nmap-port-scanning](local://nmap-port-scanning); [rustscan](local://rustscan)

**Service Vulnerability Scanning: automated detection of known vulnerabilities in discovered services using signature-based and behavioral checks**

Vulnerability scanning correlates service versions with known CVEs and tests for exploitable conditions. Techniques: (1) Version-based: match service version against CVE databases (NVD, Vulners); (2) Credentialed scanning: authenticate to services for deeper checks (local checks, patch level); (3) Configuration auditing: check against benchmarks (CIS, STIG); (4) Web application scanning: crawl + attack (SQLi, XSS, path traversal); (5) Protocol-specific: SMB (MS17-010, SMBGhost), RDP (BlueKeep), SSH (weak kex/ciphers), TLS (Heartbleed, POODLE); (6) Database: default creds, excessive privileges, weak encryption; (7) Cloud metadata: IMDSv1/v2, metadata exposure. Tools: nmap --script vuln, Nessus, OpenVAS, Nuclei, Nikto, SQLMap, custom scripts. Bypass: WAF/IPS evasion, rate limiting, credential rotation, patch management. Detection: monitor for high-volume scanning, known scanner User-Agents, sequential port/service probes.

- *Disproof:* WAF/IPS with evasion detection, rate limiting, credential rotation, patch management, network segmentation
- *Evidence:* high_confidence — [bluekeep-detection](local://bluekeep-detection); [cis-benchmarks](local://cis-benchmarks); [eternalblue-detection](local://eternalblue-detection)

**Banner Grabbing: retrieve service version and configuration information from open ports via protocol-specific handshakes**

Banner grabbing collects identifying information from network services to fingerprint versions and configurations. Techniques: (1) HTTP: GET / HTTP/1.0 with Host header, analyze Server header, X-Powered-By, Via; (2) SSH: connect and read banner before key exchange (SSH-2.0-OpenSSH_8.9); (3) FTP: connect, read 220 banner with version (vsftpd 3.0.3); (4) SMTP: EHLO/HELO, read 220/250 banner (Postfix, Exim, Exchange); (5) POP3/IMAP: connect, read CAPABILITY banner; (6) MySQL: initial handshake packet reveals version; (7) PostgreSQL: startup message reveals version; (8) RDP: negotiate security protocol, read certificate; (9) SMB: negotiate dialect, read OS/version; (10) SNMP: GET request with community string. Tools: nmap -sV, netcat, telnet, banner-grab scripts, amap. Bypass: banner obfuscation (ServerTokens Prod, ServerSignature Off), custom banners, honeypots. Detection: monitor for rapid sequential connections to multiple ports, unusual User-Agent strings.

- *Disproof:* Banner obfuscation (ServerTokens Prod, ServerSignature Off), custom banners, honeypots, connection rate limiting
- *Evidence:* high_confidence — [http-server-header](local://http-server-header); [nmap-service-detection](local://nmap-service-detection); [owasp-fingerprinting](local://owasp-fingerprinting)

**Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement and privilege escalation**

Post-exploitation enumeration expands access from initial foothold. Techniques: (1) Process enumeration: ps, tasklist, Get-Process, ps aux for running services and owners; (2) Service enumeration: sc query, Get-Service, systemctl list-units for installed services, permissions, binary paths; (3) Scheduled tasks: schtasks /query, Get-ScheduledTask, crontab -l for persistence mechanisms; (4) Registry: HKLM\SYSTEM\CurrentControlSet\Services for service config, ImagePath, FailureActions; (5) Network connections: netstat -ano, ss -tulpn, Get-NetTCPConnection for active sessions and listeners; (6) Token enumeration: whoami /priv, Get-TokenInformation for impersonation tokens, SeImpersonatePrivilege; (7) Lateral movement paths: SMB sessions (net session, Get-SmbSession), RDP sessions (qwinsta, query session), WinRM listeners (Get-PSSessionConfiguration); (8) Credential hunting: LSASS dumping (sekurlsa::logonpasswords), SAM/NTDS extraction (secretsdump.py), cached credentials, DPAPI keys; (9) Kerberos delegation: unconstrained/constrained delegation enumeration (Find-Delegation, Get-ADComputer); (10) Cloud metadata: IMDS (curl 169.254.169.254), instance profiles, managed identities, GCP metadata, Azure IMDS. Tools: PowerView, BloodHound, Seatbelt, SharpHound, Rubeus, Mimikatz, CrackMapExec, NetExec, LaZagne, SharpDPAPI. Mitigation: Credential Guard, LSA Protection (RunAsPPL), Restricted Admin Mode, tiered administration, monitoring for enumeration tools (EDR), network segmentation, least privilege, regular credential rotation.

- *Disproof:* Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, EDR monitoring, network segmentation, least privilege
- *Evidence:* high_confidence — [bloodhound](local://bloodhound); [mimikatz](local://mimikatz); [powerview](local://powerview)

**Post-Exploitation Service Enumeration: enumerate services, sessions, and privileges after initial access for lateral movement**

Post-exploitation enumeration expands access from initial foothold. Techniques: (1) Process enumeration: ps, tasklist, Get-Process for running services; (2) Service enumeration: sc query, Get-Service, systemctl for installed services and permissions; (3) Scheduled tasks: schtasks, Get-ScheduledTask for persistence mechanisms; (4) Registry: HKLM\SYSTEM\CurrentControlSet\Services for service config; (5) Network connections: netstat, ss, Get-NetTCPConnection for active sessions; (6) Token enumeration: whoami /priv, Get-TokenInformation for impersonation tokens; (7) Lateral movement paths: SMB sessions (net session), RDP sessions (qwinsta), WinRM listeners; (8) Credential hunting: LSASS dumping (sekurlsa::logonpasswords), SAM/NTDS extraction, cached credentials; (9) Kerberos delegation: unconstrained/constrained delegation enumeration (Find-Delegation); (10) Cloud metadata: IMDS, instance profiles, managed identities. Tools: PowerView, BloodHound, Seatbelt, SharpHound, Rubeus, Mimikatz, CrackMapExec. Mitigation: credential guard, LSA protection, restricted admin mode, tiered administration, monitoring for enumeration tools.

- *Disproof:* Credential Guard, LSA Protection, Restricted Admin Mode, tiered administration, monitoring for enumeration tools
- *Evidence:* high_confidence — [bloodhound](local://bloodhound); [mimikatz](local://mimikatz); [powerview](local://powerview)

**SMB Enumeration: enumerate shares, users, groups, policies, and domain information via SMB/RPC**

SMB enumeration reveals Windows domain and host information. Techniques: (1) Share enumeration: net view, smbclient -L, enum4linux-ng, nmap smb-enum-shares; (2) Null session: anonymous IPC$ connection for user/group enumeration (pre-Windows 2000, disabled by default); (3) User enumeration: rpcclient enumdomusers, enum4linux-ng -U, samrdump.py; (4) Group enumeration: rpcclient enumdomgroups, group membership; (5) Password policy: rpcclient getdompwinfo for min age, max age, lockout threshold; (6) Domain info: rpcclient querydominfo, lsaenumsid; (7) LSA secrets: lsaenumprivs, lsaretrievprivatedata; (8) Registry: remote registry access via winreg pipe; (9) Service enumeration: svcctl pipe for service list; (10) Printer enumeration: spoolss for print spooler info. Tools: enum4linux-ng, rpcclient, smbclient, crackmapexec, nmap smb scripts, smbmap. Mitigation: disable null sessions (RestrictAnonymous=1/2), restrict RPC via firewall, enable SMB signing, disable SMBv1, strong passwords, account lockout, monitor Event ID 4624/4625.

- *Disproof:* RestrictAnonymous=2, restrict RPC, SMB signing, disable SMBv1, strong passwords, account lockout, monitor auth events
- *Evidence:* high_confidence — [crackmapexec](local://crackmapexec); [enum4linux-ng](local://enum4linux-ng); [null-session-restrict](local://null-session-restrict)

**SNMP Enumeration: extract system information, user accounts, network interfaces, and configuration via SNMP community strings**

SNMP enumeration leverages SNMP protocol for detailed system reconnaissance. Techniques: (1) Community string brute force: public, private, cisco, admin, snmp, community; (2) SNMPv1/v2c: snmpwalk, snmpbulkwalk for full MIB tree; (3) System info: sysDescr (1.3.6.1.2.1.1.1), sysObjectID, sysUpTime, sysContact, sysName, sysLocation; (4) Network interfaces: ifTable (1.3.6.1.2.1.2.2) for IP/MAC/speed; (5) IP routing: ipRouteTable (1.3.6.1.2.1.4.21) for routing table; (6) TCP/UDP endpoints: tcpConnTable, udpTable for listening ports; (7) User accounts: HOST-RESOURCES-MIB hrSWRunTable, Windows OID 1.3.6.1.4.1.77.1.2.25; (8) Process list: hrSWRunTable for running processes; (9) Storage: hrStorageTable for disk info; (10) SNMPv3: username enumeration via auth failure messages. Tools: snmpwalk, snmpbulkwalk, onesixtyone, snmp-check, nmap snmp scripts, braa. Mitigation: SNMPv3 only (authPriv), strong community strings, restrict SNMP access via ACL/VACM, disable if unused, change default community strings.

- *Disproof:* SNMPv3 authPriv only, strong community strings, restrict via ACL/VACM, disable if unused
- *Evidence:* high_confidence — [onesixtyone](local://onesixtyone); [snmp-enum](local://snmp-enum); [snmpv3-security](local://snmpv3-security)

**LDAP Enumeration: query directory services for users, groups, computers, trusts, and password policies**

LDAP enumeration extracts Active Directory and directory service information. Techniques: (1) Anonymous bind: ldapsearch -x -H ldap://target -b "dc=domain,dc=com" for naming contexts; (2) Naming contexts: rootDSE attributes (defaultNamingContext, configurationNamingContext, schemaNamingContext); (3) User enumeration: filter (objectClass=user) with attributes (sAMAccountName, userPrincipalName, mail, lastLogon, pwdLastSet, userAccountControl); (4) Group enumeration: (objectClass=group) with member, memberOf; (5) Computer enumeration: (objectClass=computer) for OS version, lastLogon; (6) Trust enumeration: (objectClass=trustedDomain) for domain trusts; (7) Password policy: (objectClass=domainDNS) with maxPwdAge, minPwdAge, lockoutDuration, lockoutThreshold; (8) GPO enumeration: (objectClass=groupPolicyContainer); (9) SPN enumeration: (servicePrincipalName=*) for kerberoasting targets; (10) ACL enumeration: nTSecurityDescriptor for permissions. Tools: ldapsearch, ldapdomaindump, adfind, windapsearch, BloodHound (SharpHound), enum4linux-ng. Mitigation: disable anonymous bind, restrict LDAP access via firewall, enable LDAP signing, LDAP channel binding, monitor for anomalous LDAP queries.

- *Disproof:* Disable anonymous bind, restrict LDAP access, LDAP signing, channel binding, monitor anomalous queries
- *Evidence:* high_confidence — [bloodhound-ldap](local://bloodhound-ldap); [ldap-anon-bind](local://ldap-anon-bind); [ldap-signing](local://ldap-signing)

**RDP Enumeration: identify RDP configuration, security settings, and exposed credentials via RDP protocol**

RDP enumeration discovers Remote Desktop configuration and vulnerabilities. Techniques: (1) Service detection: nmap -p 3389 -sV for RDP version, security protocol; (2) NLA detection: check for CredSSP support (Network Level Authentication); (3) Certificate extraction: TLS certificate from RDP for hostname, CA, validity; (4) BlueKeep check: CVE-2019-0708 via specific channel negotiation; (5) DejaBlue check: CVE-2019-1181/1182 via dynamic virtual channels; (6) Username enumeration: RDP login screen timing (patched in newer versions); (7) Brute force: hydra, crowbar, nmap rdp-brute for credential testing; (8) Session enumeration: qwinsta /server:target for active/disconnected sessions; (9) RDP gateway: check for RD Gateway role on 443; (10) Drive redirection: check for client drive mapping exposure. Tools: nmap (rdp-ntlm-info, rdp-enum-encryption, rdp-vuln-ms12-020), xfreerdp, rdesktop, hydra, crowbar. Mitigation: enable NLA, restrict RDP via firewall/VPN, disable if unused, strong passwords, account lockout, MFA, RD Gateway with MFA, patch BlueKeep/DejaBlue, monitor Event ID 4624/4625 logon type 10.

- *Disproof:* Enable NLA, restrict RDP via firewall/VPN, disable if unused, strong passwords, MFA, RD Gateway, patch vulnerabilities
- *Evidence:* high_confidence — [bluekeep-detection](local://bluekeep-detection); [dejablue](local://dejablue); [nmap-rdp-scripts](local://nmap-rdp-scripts)

**SSL/TLS Analysis: analyze certificate details, cipher suites, protocol versions, and configuration weaknesses**

SSL/TLS analysis reveals certificate validity, weak configurations, and exposure. Techniques: (1) Certificate extraction: subject, issuer, SAN, validity, key algorithm, signature algorithm; (2) Certificate transparency: CT log search for all certs for domain; (3) Cipher suite enumeration: supported ciphers, preference order, PFS, TLS 1.0/1.1/1.2/1.3; (4) Vulnerability checks: Heartbleed (CVE-2014-0160), POODLE, BEAST, CRIME, BREACH, FREAK, LOGJAM, DROWN; (5) Certificate pinning bypass: custom trust stores, Frida/Objection; (6) SNI analysis: virtual host certificates, wildcard scope; (7) OCSP/CRL validation: revocation checking; (8) ALPN/NPN: HTTP/2, HTTP/3 support. Tools: testssl.sh, sslyze, nmap ssl scripts, openssl s_client, cipher-scan. Mitigation: TLS 1.2+, strong ciphers (ECDHE+AES-GCM), HSTS, certificate pinning, OCSP stapling, short validity, automated renewal.

- *Disproof:* TLS 1.2+, strong ciphers, HSTS, certificate pinning, OCSP stapling, short validity, automated renewal
- *Evidence:* high_confidence — [certificate-transparency](local://certificate-transparency); [heartbleed](local://heartbleed); [hsts](local://hsts)

## Validation

_No verified validation items yet._ Derived from evidence only, so this section is empty rather than plausible.


## False-positive rejection

_No verified fp_rule items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Known bypasses

_No verified bypass items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Chaining

_No verified chain_link items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Impact

_No verified impact items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Coverage gap

These stages have no verified evidence and are therefore absent above: Preconditions, Reconnaissance signals, Validation, False-positive rejection, Known bypasses, Chaining, Impact.
A procedure with a missing validation stage is not safe to act on — it produces findings rather than proofs.

---

*Generated from the evidence base. Where this file and the database disagree, the database is correct.*
