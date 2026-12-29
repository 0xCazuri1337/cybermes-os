# Methodology — LDAP as an Attack Surface

> Derived from 19 verified items. Regenerate with `python -m wks.methodgen --class ad_ldap --apply`. Do not hand-edit: this file is a projection of the evidence, and edits are lost on the next cycle.

**Surface.** Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.

**References.** CWE-90

## Preconditions

_No verified prerequisite items yet._ Derived from evidence only, so this section is empty rather than plausible.


## Reconnaissance signals

_No verified signal items yet._ Derived from evidence only, so this section is empty rather than plausible.


## 1. Test sequence

_Concrete mutations to try. Each is written to be executable, not to be a description of the vulnerability._

**AD CS (Certificate Services) enumeration via LDAP reveals certificate templates, CAs, and ESC vulnerabilities**

Active Directory Certificate Services (AD CS) configuration is stored in LDAP under CN=Configuration,CN=Public Key Services. Attack chain: (1) Anonymous or authenticated LDAP bind, (2) Query CN=Certificate Templates,CN=Public Key Services,CN=Services,CN=Configuration for vulnerable templates (ESC1-ESC15), (3) Identify templates with: Enrollment rights for low-priv users, Client Authentication EKU, No manager approval, Authorized signatures=0, (4) Query CN=Enrollment Services for CA names, (5) Query CN=CDP, CN=AIA for CRL/OCSP endpoints, (6) Check msPKI-Certificate-Name-Flag for SAN enablement (ESC1), msPKI-Enrollment-Flag for CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT (ESC2/3). Key ESC templates: ESC1 (User + Client Auth + SAN), ESC2 (User + Any Purpose), ESC3 (User + Certificate Request Agent), ESC4 (Vulnerable template permissions), ESC6/7 (EDITF_ATTRIBUTESUBJECTALTNAME2). Tools: Certipy (certipy find -u user -p pass -dc-ip DC), Certify (Certify.exe find /vulnerable), PKINITtools (gettgtpkinit.py), BloodHound (AD CS edges). Detection: High volume LDAP queries to Configuration/ Public Key Services, Event ID 4886 (Certificate template access), Certipy/Certify user agents. Mitigation: Restrict template enrollment rights, require manager approval, remove Client Authentication EKU from sensitive templates, disable EDITF_ATTRIBUTESUBJECTALTNAME2, monitor template changes (Event ID 5136).

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [certify-github](local://certify-github); [certipy-github](local://certipy-github); [github.com](https://github.com/ly4k/Certipy)

**Anonymous LDAP bind enables unauthenticated enumeration of Active Directory objects and attributes**

Active Directory allows anonymous LDAP binds by default (unless explicitly disabled). Attack chain: (1) Connect to LDAP port 389/636 without credentials, (2) Query RootDSE for naming contexts (defaultNamingContext, configurationNamingContext, schemaNamingContext), (3) Enumerate all domain objects: users, groups, computers, OUs, trusts, GPOs, (4) Extract sensitive attributes: userPassword, unixUserPassword, supplementalCredentials, msDS-KeyCredentialLink, msDS-SupportedEncryptionTypes, (5) Identify high-value targets: Domain Admins, Enterprise Admins, Schema Admins, service accounts with SPNs, adminSDHolder, krbtgt. Tools: ldapsearch (OpenLDAP), ldapdomaindump, Windapsearch, BloodHound (SharpHound -c All -d domain --ldap), adfind.exe, PowerView (Get-Domain*), LdapEnum.py. Detection: Event ID 4624 type 3 (anonymous logon), Event ID 4768/4769 with anonymous, high volume LDAP queries from single source, unusual LDAP bind DN (empty). Mitigation: Disable anonymous bind (Set-ADDomain -LDAPSRequired $true, dsHeuristics bit 7), require LDAP signing, enable LDAPS only, restrict LDAP access to admin networks, monitor LDAP traffic.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [github.com](https://github.com/ropnop/windapsearch); [ldapdomaindump-github](local://ldapdomaindump-github); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/anonymous-ldap-operations-in-active-directory)

**LDAP Sensitive Attribute Enumeration: Extract sensitive attributes (unicodePwd, userPassword, supplementalCredentials, msDS-KeyCredentialLink)**

Sensitive LDAP attribute chain: (1) Authenticated LDAP bind (any valid domain user), (2) Query for sensitive attributes: unicodePwd (NT hash), userPassword, supplementalCredentials (Kerberos keys), msDS-KeyCredentialLink (WHfB keys), (3) Requires Replicating Directory Changes All or Domain Admin for unicodePwd, (4) Tools: ldapsearch, secretsdump.py (LDAP), gpp-decrypt, (5) DCSync via LDAP: replicate secrets from DC, (6) Impact: Credential theft, offline cracking, golden ticket, (7) Real-world: DCSync, shadow credentials (msDS-KeyCredentialLink), (8) Prevention: Restrict Replicating Directory Changes, monitor sensitive attribute reads, tiered admin model.

- *Disproof:* Replicating Directory Changes restricted, sensitive attribute reads monitored, tiered admin model implemented
- *Evidence:* high_confidence — [adsecurity.org](https://adsecurity.org/?p=1729); [github.com](https://github.com/fortra/impacket/blob/master/examples/secretsdump.py); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/5a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e)

**LDAP passback attack captures NTLM hashes via malicious LDAP referrals from compromised printers/NAS**

LDAP passback exploits devices (printers, NAS, scanners) configured with LDAP authentication. Attack chain: (1) Identify device with LDAP auth (web interface, embedded LDAP client), (2) Modify device LDAP server config to point to attacker-controlled LDAP server (or use existing LDAP referral), (3) Trigger authentication (test connection, scan to email, address book lookup), (4) Device sends NTLM auth to attacker LDAP server, (5) Capture NTLMv2 hash (NTLMv2-SSP), (6) Relay hash (ntlmrelayx.py) or crack offline. Vulnerable devices: HP/Konica/Xerox printers (Address Book LDAP), Synology/QNAP NAS (LDAP auth), VMware vCenter (LDAP), Cisco ISE, FortiGate, Palo Alto. Tools: ntlmrelayx.py -t ldap://attacker -smb2support, Responder.py -I eth0 -rdw, custom LDAP server (ldap3 Python). Detection: Outbound LDAP connections from devices to unusual IPs, NTLM auth from device IPs, Event ID 4624 type 3 from printer/NAS IPs. Mitigation: Disable LDAP auth on devices if not needed, use LDAPS with cert validation, restrict device network access (VLAN), monitor outbound LDAP/NTLM from device subnets, use service accounts with complex passwords for device LDAP bind.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [github.com](https://github.com/lgandx/Responder); [ldap-passback-printer](local://ldap-passback-printer); [learn.microsoft.com](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/securing-devices)

**LDAP SASL Bind with Kerberos (GSSAPI): Authenticate via Kerberos tickets over LDAP for pass-the-ticket**

LDAP SASL GSSAPI chain: (1) LDAP supports SASL GSSAPI mechanism for Kerberos authentication, (2) Attacker has Kerberos TGT or service ticket (via AS-REQ, TGS-REQ, or theft), (3) ldapsearch -Y GSSAPI authenticates using ticket, no password needed, (4) Tools: ldapsearch (OpenLDAP), windapsearch, ldapdomaindump with -Y GSSAPI, (5) Use cases: Pass-the-ticket, silver ticket, golden ticket via LDAP, (6) Impact: Authenticated LDAP enumeration without password, (7) Real-world: Post-exploitation after Kerberos compromise, (8) Prevention: Monitor SASL bind anomalies, restrict Kerberos delegation, PAC validation.

- *Disproof:* SASL bind anomalies monitored, Kerberos delegation restricted, PAC validation enforced
- *Evidence:* high_confidence — [attack.mitre.org](https://attack.mitre.org/techniques/T1558/003/); [github.com](https://github.com/ropnop/windapsearch); [ldapwiki.com](https://ldapwiki.com/wiki/SASL%20GSSAPI)

**Simple LDAP Bind Credential Testing: Validate credentials via LDAP simple bind for password spraying**

Simple bind credential testing chain: (1) LDAP simple bind (port 389) sends credentials in cleartext, (2) Test username:password combinations via bind operation, (3) Success = valid credentials, failure codes distinguish bad user vs bad pass, (4) Tools: ldapsearch, crackmapexec, kerbrute (LDAP mode), custom scripts, (5) LDAP error codes: 49 (invalid creds), 525 (user not found), 530 (not permitted to logon), 531 (not permitted at this time), 532 (password expired), 533 (account disabled), 701 (account expired), 773 (password reset required), (6) Impact: Password spraying, credential validation, user enumeration, (7) Real-world: Common in AD environments, LDAPS (636) encrypts but still vulnerable, (8) Prevention: Enforce LDAPS, account lockout policies, MFA, monitor bind failures.

- *Disproof:* LDAPS enforced, account lockout policies active, MFA enabled, bind failures monitored
- *Evidence:* high_confidence — [github.com](https://github.com/byt3bl33d3r/CrackMapExec); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/18d8fbe8-a9d6-4f49-9d0c-062f4a7337e6)

**User account enumeration via LDAP reveals admin accounts, service accounts, password policies, and Kerberoastable SPNs**

User accounts (objectClass=user) are primary targets. Attack chain: (1) LDAP bind, (2) Query all users: (&(objectClass=user)(objectCategory=person)), (3) Extract: sAMAccountName, userPrincipalName, displayName, memberOf (group membership), adminCount (AdminSDHolder protected), servicePrincipalName (SPNs for Kerberoasting), userAccountControl (DONT_REQUIRE_PREAUTH for AS-REP roasting, PASSWD_NOTREQD, ENCRYPTED_TEXT_PWD_ALLOWED), lastLogonTimestamp, pwdLastSet, msDS-SupportedEncryptionTypes, primaryGroupID, sidHistory, (4) Identify: Domain Admins/Enterprise Admins/Schema Admins (adminCount=1), service accounts with SPNs (Kerberoasting), accounts with DONT_REQUIRE_PREAUTH (AS-REP roasting), stale admins (lastLogonTimestamp old), accounts with weak encryption (RC4 only), (5) Password policy: domain functional level, minPasswordLength, passwordHistory, lockoutThreshold from domain object. Tools: PowerView (Get-DomainUser, Get-DomainUser -SPN, Get-DomainUser -PreauthNotRequired), BloodHound (User nodes, HasSPN, DontRequirePreauth), ADFind (adfind.exe -f "objectClass=user"), Kerbrute (kerbrute userenum). Detection: High volume user enumeration, queries for servicePrincipalName, userAccountControl=DONT_REQUIRE_PREAUTH, Kerberos AS-REQ for non-existent users (kerbrute). Mitigation: Restrict user enumeration, remove SPNs from service accounts where possible, enable AES encryption, Protected Users group, monitor AS-REP roasting (Event ID 4768 with etype 0x17).

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [adfind-user](local://adfind-user); [github.com](https://github.com/ropnop/kerbrute); [harmj0y-kerberoast](local://harmj0y-kerberoast)

**LDAP Channel Binding Token (CBT) prevents credential forwarding and NTLM relay over LDAPS**

Channel Binding Token (CBT) binds the TLS channel to the authentication exchange. Attack chain without CBT: (1) Attacker intercepts LDAPS connection (MITM), (2) Terminates TLS at attacker, establishes new TLS to DC, (3) Forwards NTLM/Kerberos credentials, (4) DC accepts because auth is valid, (5) Attacker impersonates victim. With CBT: (1) Client computes CBT = SHA256(TLS server certificate), (2) Includes CBT in SASL bind (NTLM/Kerberos), (3) DC verifies CBT matches its TLS certificate, (4) MITM fails because attacker's cert differs. Configuration: (1) DC: LdapEnforceChannelBinding = 1 (Require), 2 (When Supported), (2) Client: SchUseStrongCrypto, TLS 1.2+, valid certs, (3) Registry: HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters\LdapEnforceChannelBinding. Testing: ntlmrelayx.py -t ldaps://DC (should fail with CBT), LdapRelayScan. Detection: Event ID 2889 (Channel binding validation failure), Event ID 2888 (Channel binding not provided when required). Mitigation: Deploy LdapEnforceChannelBinding=2 (When Supported) first, monitor for failures, then enforce =1, ensure all clients support CBT (Windows 10 1903+, Server 2019+).

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [github.com](https://github.com/topotam/PetitPotam); [ldaprelayscan-cbt](local://ldaprelayscan-cbt); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding)

**LDAP injection in web applications allows unauthorized directory queries and modifications**

LDAP injection occurs when user input is unsanitized in LDAP search filters. Attack chain: (1) Identify LDAP-based auth/search in web app (login, search, directory lookup), (2) Inject filter control characters: * (wildcard), ) (close filter), ( (open filter), \ (escape), \2a (encoded *), \28 (encoded (), \29 (encoded )), (3) Bypass authentication: username=*)(userPassword=*)), (4) Extract all users: search=*)(objectClass=*)), (5) Modify directory: if write access, inject modify operations. Common patterns: login filters: (&(uid={input})(userPassword={pass})), search filters: (|(cn={input})(sn={input})). Tools: LDAPInjector (ldapinjection.py), custom scripts, Burp Suite LDAP injection plugins. Detection: Unusual LDAP filter patterns in app logs, high volume LDAP queries from web server, LDAP errors (invalid filter syntax). Mitigation: Input validation (allowlist), escape LDAP special chars (\, *, (, ), NUL), use parameterized LDAP APIs (DirectorySearcher.Filter with Parameter), least privilege LDAP bind account, WAF rules for LDAP injection patterns.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [blackhat-ldap-injection](local://blackhat-ldap-injection); [blackhat.com](https://www.blackhat.com/docs/us-15/materials/us-15-Michaud-LDAP-Injection-Exploitation-And-Defense.pdf); [github.com](https://github.com/ANSSI-FR/LDAPInjector)

**LDAP enumeration of trust relationships reveals inter-forest/domain trusts, trust direction, and trust attributes for abuse**

Trust objects stored in LDAP under CN=System,<domainDN> (domain trusts) and CN=Partitions,CN=Configuration,CN=Services (forest trusts). Attack chain: (1) LDAP bind, (2) Query trustedDomain objects: trustDirection (0=disabled, 1=inbound, 2=outbound, 3=both), trustType (1=downlevel, 2=uplevel, 3=MIT, 4=DCE, 5=forest), trustAttributes (0x01=non-transitive, 0x02=UPLEVEL_ONLY, 0x04=QUARANTINED, 0x08=FOREST_TRANSITIVE, 0x10=CROSS_ORGANIZATION, 0x20=WITHIN_FOREST, 0x40=TREAT_AS_EXTERNAL, 0x80=USES_RC4_ENCRYPTION, 0x100=PIM_TRUST), (3) Identify bidirectional trusts (trustDirection=3), forest trusts (trustType=5), trusts with USES_RC4_ENCRYPTION (kerberos RC4), (4) Query trustPartner for target domain/forest name, (5) Check for SID filtering (trustAttributes & 0x40), (6) Abuse: Kerberos delegation across trusts, SID history injection, Golden Ticket with Enterprise Admins SID. Tools: PowerView (Get-DomainTrust, Get-ForestTrust), BloodHound (Trust edges), ADFind (adfind.exe -f "objectClass=trustedDomain"), Netdom (netdom query /domain:domain trust). Detection: LDAP queries to trustedDomain objects, unusual trust enumeration from non-admin workstations, Kerberos TGT requests for trusted domains. Mitigation: SID filtering (default), selective authentication, trust quarantine, monitor trust changes (Event ID 5136 on trustedDomain), restrict RC4 on trusts.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [adfind-trust](local://adfind-trust); [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [harmj0y-trust](local://harmj0y-trust)

**LDAP pagination (Simple Paged Results) bypasses size limits for large directory enumeration**

Active Directory enforces MaxPageSize (default 1000) and MaxResultSetSize (default 262144) limits. Attack chain: (1) LDAP bind, (2) Request with Simple Paged Results control (OID 1.2.840.113556.1.4.319), (3) Set page size <= MaxPageSize (default 1000), (4) Iterate pages using cookie from previous response until cookie is empty, (5) Bypasses MaxResultSetSize limit by streaming results. Tools: ldapsearch -E pr=1000/noprompt (OpenLDAP), PowerView (uses paging automatically), ldap3 Python library (paged_search), adfind.exe (handles paging automatically). Detection: High volume LDAP search requests with PagedResults control, many sequential searches from single source. Mitigation: Monitor for excessive paged searches, reduce MaxPageSize via GPO (ldapServerMaxPageSize), implement rate limiting on LDAP connections, alert on searches returning >10k objects.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [adfind-paging](local://adfind-paging); [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm)

**Anonymous LDAP Bind: Enumerate AD domain information via unauthenticated LDAP queries**

Anonymous LDAP bind chain: (1) Domain controller LDAP port 389/636 allows anonymous bind, (2) Query rootDSE for namingContexts, (3) Enumerate users, groups, computers, GPOs, trusts, (4) Extract: domain SID, password policy, lockout policy, (5) Tools: ldapsearch, enum4linux-ng, windapsearch, ldapdomaindump, (6) Impact: Reconnaissance, user enumeration for password attacks, (7) Real-world: Default config in older AD, some orgs enable for legacy apps, (8) Prevention: Disable anonymous bind (dsHeuristics), restrict LDAP to authenticated users.

- *Disproof:* Anonymous bind disabled (dsHeuristics), LDAP restricted to authenticated users only
- *Evidence:* high_confidence — [github.com](https://github.com/cddmp/enum4linux-ng); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/0f6e31a3-c95d-4d56-9cb8-9b47d2e4e4e5)

**Computer account enumeration via LDAP reveals machine accounts, OS versions, last logon, and potential RBCD targets**

Computer accounts (objectClass=computer) reveal critical attack surface. Attack chain: (1) LDAP bind, (2) Query all computers: (&(objectClass=computer)(|(operatingSystem=*Server*)(operatingSystem=*Workstation*))), (3) Extract attributes: dNSHostName, operatingSystem, operatingSystemVersion, operatingSystemServicePack, lastLogonTimestamp, pwdLastSet, msDS-SupportedEncryptionTypes (encryption types), msDS-AllowedToActOnBehalfOfOtherIdentity (RBCD), userAccountControl (TRUSTED_FOR_DELEGATION, TRUSTED_TO_AUTH_FOR_DELEGATION, PASSWD_NOTREQD), servicePrincipalName (SPNs for Kerberoasting), (4) Identify: unconstrained delegation (TRUSTED_FOR_DELEGATION), constrained delegation (msDS-AllowedToDelegateTo), RBCD (msDS-AllowedToActOnBehalfOfOtherIdentity), old OS versions (Server 2008/2012), stale computers (pwdLastSet > 30 days), SPNs for Kerberoasting. Tools: PowerView (Get-DomainComputer), BloodHound (Computer nodes, delegation edges), ADFind (adfind.exe -f "objectClass=computer"), LDAPDomainDump (computer table). Detection: LDAP queries with objectClass=computer filter, high volume computer enumeration, queries for msDS-AllowedToActOnBehalfOfOtherIdentity. Mitigation: Restrict computer enumeration permissions, disable unconstrained delegation, monitor delegation changes, MachineAccountQuota=0, regular computer account cleanup.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [adfind-computer](local://adfind-computer); [github.com](https://github.com/dirkjanm/ldapdomaindump); [joeware.net](https://www.joeware.net/freetools/tools/adfind/index.htm)

**LDAP enumeration of DNS zones and records reveals internal network topology, hosts, and potential takeover targets**

AD-integrated DNS zones stored in LDAP under CN=MicrosoftDNS,DC=DomainDnsZones,CN=System,<domainDN> and CN=MicrosoftDNS,DC=ForestDnsZones,CN=System,<domainDN>. Attack chain: (1) LDAP bind, (2) Query dnsZone objects for all zones (forward, reverse, stub, conditional forwarders), (3) For each zone: query dnsNode objects for records (A, AAAA, CNAME, MX, NS, SRV, TXT, PTR), (4) Extract all hostnames and IPs for internal reconnaissance, (5) Identify: dangling CNAMEs (subdomain takeover), old A records (stale hosts), SRV records for service discovery (_ldap._tcp, _kerberos._tcp, _msdcs), (6) Check DNS scavenging settings (no-refresh/refresh intervals), (7) Zone transfer simulation via LDAP (if allowed). Tools: PowerView (Get-DNSZone, Get-DNSRecord), ADFind (adfind.exe -f "objectClass=dnsZone"), dnsenum (dnsenum.pl --enum), BloodHound (DNS edges). Detection: High volume LDAP queries to DomainDnsZones/ForestDnsZones, Event ID 5136 on dnsZone/dnsNode objects. Mitigation: Restrict DNS zone enumeration permissions, enable DNS scavenging, monitor zone transfers, secure dynamic updates (secure only).

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [adfind-dns](local://adfind-dns); [dnsenum-github](local://dnsenum-github); [github.com](https://github.com/fwaeytens/dnsenum)

**LDAP enumeration of Group Policy Objects (GPOs) reveals applied policies, scripts, and misconfigurations**

Group Policy Objects are stored in LDAP under CN=Policies,CN=System,<domainDN> and CN={GUID},CN=Policies,CN=System,<domainDN>. Attack chain: (1) LDAP bind (anonymous if allowed, else authenticated), (2) Query CN=Policies,CN=System for all GPO GUIDs, (3) For each GPO: read displayName, gPCFileSysPath (SYSVOL path), versionNumber, gPCMachineExtensionNames, gPCUserExtensionNames, (4) Map GPOs to OUs via gPLink attribute on OU objects, (5) Read SYSVOL scripts: \\domain\SYSVOL\domain\Policies\{GUID}\Machine\Scripts\Startup\, User\Scripts\Logon\, (6) Identify misconfigurations: Writable SYSVOL scripts by authenticated users, GPOs applying to Domain Controllers with weak settings, startup/logon scripts with embedded credentials. Tools: PowerView (Get-GPO, Get-GPOReport), GPOZa (gpoza.py), BloodHound (GPO edges: GpLink, AllowedToAct), ADFind (adfind.exe -f "objectClass=groupPolicyContainer"). Detection: LDAP queries to CN=Policies,CN=System, SYSVOL access (Event ID 5145), GPO modification (Event ID 5136). Mitigation: Restrict SYSVOL write permissions, signed scripts only, GPO backup/monitoring, tiered admin (Tier 0 GPOs separate).

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [adfind-gpo](local://adfind-gpo); [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [gpoza-github](local://gpoza-github)

**LDAP Paged Results Enumeration: Bypass MaxPageSize limits to enumerate entire domain via paged searches**

LDAP paged results chain: (1) AD MaxPageSize default 1000 limits single search results, (2) Paged Results Control (1.2.840.113556.1.4.319) allows pagination, (3) Iterate through all objects: users, groups, computers, GPOs, OUs, (4) Tools: ldapsearch -E pr=1000, adfind, windapsearch, ldapdomaindump, (5) Combine with attribute scoping for targeted enumeration, (6) Impact: Complete domain reconnaissance, attack path mapping, (7) Real-world: Standard enumeration technique, works with any valid bind, (8) Prevention: Monitor high-volume LDAP queries, restrict search scope via ACLs.

- *Disproof:* High-volume LDAP queries monitored, search scope restricted via ACLs
- *Evidence:* high_confidence — [github.com](https://github.com/ropnop/windapsearch); [learn.microsoft.com](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e)

**LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)**

LDAPS bypass chain: (1) LDAPS (port 636) uses TLS over LDAP, (2) Weak TLS config: self-signed cert, TLS 1.0/1.1, weak ciphers, no cert validation, (3) Attacker MITMs LDAPS: strip TLS (downgrade to 389), present fake cert, (4) StartTLS on 389: negotiate TLS on plaintext port, (5) Tools: ldapsearch -Z (StartTLS), mitmproxy, custom TLS strip, (6) Impact: Credential interception, MITM on LDAP auth, (7) Real-world: Many ADs still allow LDAP 389 + StartTLS, weak LDAPS config, (8) Prevention: Enforce LDAPS only, disable LDAP 389, require client cert validation, TLS 1.2+.

- *Disproof:* LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
- *Evidence:* high_confidence — [blog.fox-it.com](https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-channel-binding-token)

**LDAP signing requirements and enforcement prevents NTLM relay and anonymous enumeration**

LDAP signing (integrity verification) prevents tampering and relay attacks. Configuration: (1) Domain Controller: LdapServerIntegrity = 1 (Require signing) or 2 (Require signing for LDAPS), (2) Client: LdapClientIntegrity = 1 (Require signing), (3) Group Policy: Network security: LDAP client signing requirements = Require signing. Attack impact when disabled: NTLM relay to LDAP (PetitPotam, ntlmrelayx.py -t ldap://DC), anonymous enumeration, LDAP injection. Testing: ldapsearch -H ldap://DC -x -b '' -s base (should fail if signing required), ntlmrelayx.py -t ldap://DC -smb2support. Tools: ntlmrelayx.py (Impacket), PetitPotam.py, LdapRelayScan. Detection: Event ID 2889 (LDAP signing failure), Event ID 2888 (unsigned LDAP bind), NTLM relay attempts (Event ID 4624 type 3 from unusual source). Mitigation: Set LdapServerIntegrity=2 (Require signing for all), LdapClientIntegrity=1, deploy via GPO, test with LdapRelayScan before enforcement, enable LDAPS (636) with valid certs, channel binding token (CBT) for LDAPS.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [github.com](https://github.com/topotam/PetitPotam); [ldaprelayscan-github](local://ldaprelayscan-github); [learn.microsoft.com](https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding)

**LDAP schema enumeration reveals custom attributes, classes, and potential sensitive data extensions**

Active Directory schema (CN=Schema,CN=Configuration) defines all object classes and attributes. Attack chain: (1) LDAP bind, (2) Query CN=Schema,CN=Configuration for all classSchema and attributeSchema objects, (3) Identify custom extensions: lDAPDisplayName not starting with 'ms-' or 'system-', (4) Check attributeSyntax for sensitive types: 2.5.5.12 (Unicode/String), 2.5.5.5 (Object/DN), 2.5.5.10 (Boolean), 2.5.5.9 (Integer), (5) Find attributes with isSingleValued=FALSE (multi-valued), searchFlags for indexing/confidentiality (0x1=index, 0x2=container, 0x4=ANR, 0x8=tuple, 0x10=confidential, 0x20=copy on create, 0x40=member), (6) Look for attributes with searchFlags=0x10 (confidential - e.g., userPassword, unicodePwd, supplementalCredentials), (7) Identify custom objectClasses that may store sensitive data. Tools: PowerView (Get-DomainSchema), ADFind (adfind.exe -b "CN=Schema,CN=Configuration" -f "objectClass=attributeSchema"), LDP.exe, Schema Manager MMC. Detection: LDAP queries to CN=Schema,CN=Configuration, unusual schema enumeration from non-admin hosts. Mitigation: Restrict schema read permissions (default: Authenticated Users can read), monitor schema modifications (Event ID 5136), document custom extensions.

- *Disproof:* LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
- *Evidence:* high_confidence — [adfind-schema](local://adfind-schema); [github.com](https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1); [harmj0y-schema](local://harmj0y-schema)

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
