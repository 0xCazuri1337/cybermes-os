<!-- GENERATED from db/wks.db — do not edit -->
# LDAP as an Attack Surface

> surface: `ad` · CWE: CWE-90 · OWASP: —
> maturity: **researching** — 19 items, 19 supported, 0 FP rules, 0 chains

Directory queries are attacker-reachable structure: an unescaped filter changes the query, and an unsigned bind lets the response be forged.

**Aliases:** ldap, ldap injection, ldap filter injection, null bind, anonymous bind, ldap signing, channel binding

## Technique

- **AD CS (Certificate Services) enumeration via LDAP reveals certificate templates, CAs, and ESC vulnerabilities**  
  `high_confidence` · score 0.89 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/GhostPack/Certify> · <https://github.com/dirkjanm/PKINITtools> · <https://github.com/ly4k/Certipy> · <https://www.specterops.io/assets/resources/Certified_Pre-Owned.pdf> · <local://certify-github> · <local://certipy-github> · <local://pkinittools-github> · <local://sharphound-adcs> · <local://specterops-esc>
- **Anonymous LDAP bind enables unauthenticated enumeration of Active Directory objects and attributes**  
  `high_confidence` · score 0.835 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/anonymous-ldap-operations-in-active-directory> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding> · <local://ldapdomaindump-github> · <local://ms-anonymous-ldap> · <local://ms-ldap-signing> · <local://sharphound-github> · <local://windapsearch-github>
- **LDAP Sensitive Attribute Enumeration: Extract sensitive attributes (unicodePwd, userPassword, supplementalCredentials, msDS-KeyCredentialLink)**  
  `high_confidence` · score 0.835 · disproved by: Replicating Directory Changes restricted, sensitive attribute reads monitored, tiered admin model implemented
  sources: <https://adsecurity.org/?p=1729> · <https://github.com/MichaelGrafnetter/DSInternals> · <https://github.com/fortra/impacket/blob/master/examples/secretsdump.py> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/5a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e> · <https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee7a711572>
- **LDAP passback attack captures NTLM hashes via malicious LDAP referrals from compromised printers/NAS**  
  `high_confidence` · score 0.835 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/fox-it/ldap-passback> · <https://github.com/lgandx/Responder> · <https://github.com/synacktiv/CVE-2022-27925> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/securing-devices> · <local://ldap-passback-printer> · <local://ms-device-hardening> · <local://ntlmrelayx-ldap-passback> · <local://responder-ldap> · <local://synology-ldap-passback>
- **LDAP SASL Bind with Kerberos (GSSAPI): Authenticate via Kerberos tickets over LDAP for pass-the-ticket**  
  `high_confidence` · score 0.835 · disproved by: SASL bind anomalies monitored, Kerberos delegation restricted, PAC validation enforced
  sources: <https://attack.mitre.org/techniques/T1558/003/> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch> · <https://ldapwiki.com/wiki/SASL%20GSSAPI> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f>
- **Simple LDAP Bind Credential Testing: Validate credentials via LDAP simple bind for password spraying**  
  `high_confidence` · score 0.835 · disproved by: LDAPS enforced, account lockout policies active, MFA enabled, bind failures monitored
  sources: <https://github.com/byt3bl33d3r/CrackMapExec> · <https://github.com/dafthack/ldap-password-spray> · <https://github.com/ropnop/kerbrute> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/18d8fbe8-a9d6-4f49-9d0c-062f4a7337e6> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-channel-binding-token>
- **User account enumeration via LDAP reveals admin accounts, service accounts, password policies, and Kerberoastable SPNs**  
  `high_confidence` · score 0.835 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/ropnop/kerbrute> · <https://www.harmj0y.net/blog/activedirectory/kerberoasting-without-cracking/> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <local://adfind-user> · <local://harmj0y-kerberoast> · <local://kerbrute-github> · <local://powerview-user> · <local://sharphound-user>
- **LDAP Channel Binding Token (CBT) prevents credential forwarding and NTLM relay over LDAPS**  
  `high_confidence` · score 0.8265 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/zyn3rgy/LdapRelayScan> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/channel-binding-token> · <local://ldaprelayscan-cbt> · <local://ms-cbt> · <local://ms-cbt-deploy> · <local://ntlmrelayx-ldaps> · <local://petitpotam-cbt>
- **LDAP injection in web applications allows unauthorized directory queries and modifications**  
  `high_confidence` · score 0.8265 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/ANSSI-FR/LDAPInjector> · <https://learn.microsoft.com/en-us/dotnet/api/system.directoryservices.protocols.ldapconnection> · <https://owasp.org/www-community/attacks/LDAP_Injection> · <https://portswigger.net/web-security/ldap-injection> · <https://www.blackhat.com/docs/us-15/materials/us-15-Michaud-LDAP-Injection-Exploitation-And-Defense.pdf> · <local://blackhat-ldap-injection> · <local://ldapinjector-github> · <local://ms-ldap-best-practices> · <local://owasp-ldap-injection> · <local://portswigger-ldap-injection>
- **LDAP enumeration of trust relationships reveals inter-forest/domain trusts, trust direction, and trust attributes for abuse**  
  `high_confidence` · score 0.8265 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/trusts/trust-management> · <https://www.harmj0y.net/blog/activedirectory/trust-abuse/> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <local://adfind-trust> · <local://harmj0y-trust> · <local://netdom-trust> · <local://powerview-trust> · <local://sharphound-trust>
- **LDAP pagination (Simple Paged Results) bypasses size limits for large directory enumeration**  
  `high_confidence` · score 0.818 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://ldap3.readthedocs.io/en/latest/searches.html#paged-search> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-policies> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <https://www.openldap.org/doc/admin24/controls.html#Simple%20Paged%20Results> · <local://adfind-paging> · <local://ldap3-paging> · <local://ms-maxpagesize> · <local://openldap-paging> · <local://powerview-paging>
- **Anonymous LDAP Bind: Enumerate AD domain information via unauthenticated LDAP queries**  
  `high_confidence` · score 0.799 · disproved by: Anonymous bind disabled (dsHeuristics), LDAP restricted to authenticated users only
  sources: <https://github.com/cddmp/enum4linux-ng> · <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/0f6e31a3-c95d-4d56-9cb8-9b47d2e4e4e5> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/anonymous-ldap-operations-disabled>
- **Computer account enumeration via LDAP reveals machine accounts, OS versions, last logon, and potential RBCD targets**  
  `high_confidence` · score 0.799 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/dirkjanm/ldapdomaindump> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/security-best-practices/secure-service-accounts> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <local://adfind-computer> · <local://ldapdomaindump-github> · <local://ms-delegation-security> · <local://powerview-computer> · <local://sharphound-computer>
- **LDAP enumeration of DNS zones and records reveals internal network topology, hosts, and potential takeover targets**  
  `high_confidence` · score 0.799 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/fwaeytens/dnsenum> · <https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-scavenging> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <local://adfind-dns> · <local://dnsenum-github> · <local://ms-dns-scavenging> · <local://powerview-dns> · <local://sharphound-dns>
- **LDAP enumeration of Group Policy Objects (GPOs) reveals applied policies, scripts, and misconfigurations**  
  `high_confidence` · score 0.799 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/BloodHoundAD/SharpHound> · <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://github.com/fdgc/GPOZa> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/group-policy/secure-script-execution> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <local://adfind-gpo> · <local://gpoza-github> · <local://ms-sysvol-security> · <local://powerview-gpo> · <local://sharphound-gpo>
- **LDAP Paged Results Enumeration: Bypass MaxPageSize limits to enumerate entire domain via paged searches**  
  `high_confidence` · score 0.799 · disproved by: High-volume LDAP queries monitored, search scope restricted via ACLs
  sources: <https://github.com/dirkjanm/ldapdomaindump> · <https://github.com/joeware/adfind> · <https://github.com/ropnop/windapsearch> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/3a5b1c9d-3a8b-4f8a-9f8e-3a8b4f8a9f8e> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/maxpagesize-ldap-search>
- **LDAPS/Schannel Bypass: Exploit weak TLS configuration on LDAPS (636) for MITM or downgrade to LDAP (389)**  
  `high_confidence` · score 0.799 · disproved by: LDAPS only enforced, LDAP 389 disabled, client cert validation required, TLS 1.2+ enforced
  sources: <https://blog.fox-it.com/2018/12/20/dumping-ldap-credentials-via-mitm/> · <https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/9f1f44a3-2483-4e9e-87d4-4e8b95712f8f> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/configure-ldaps> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/enable-tls-1-2> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-channel-binding-token>
- **LDAP signing requirements and enforcement prevents NTLM relay and anonymous enumeration**  
  `high_confidence` · score 0.799 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/fortra/impacket/blob/master/examples/ntlmrelayx.py> · <https://github.com/topotam/PetitPotam> · <https://github.com/zyn3rgy/LdapRelayScan> · <https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/ldap-enforce-channel-binding> · <https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/channel-binding-token> · <local://ldaprelayscan-github> · <local://ms-cbt-ldap> · <local://ms-ldap-signing-detail> · <local://ntlmrelayx-ldap> · <local://petitpotam-github>
- **LDAP schema enumeration reveals custom attributes, classes, and potential sensitive data extensions**  
  `high_confidence` · score 0.763 · disproved by: LDAP signing enforced, channel binding required, anonymous bind disabled, LDAPS enforced
  sources: <https://github.com/PowerShellMafia/PowerSploit/blob/master/Recon/PowerView.ps1> · <https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/ldp> · <https://learn.microsoft.com/en-us/windows/win32/adschema/attributes-all> · <https://www.harmj0y.net/blog/activedirectory/custom-attributes-and-the-schema/> · <https://www.joeware.net/freetools/tools/adfind/index.htm> · <local://adfind-schema> · <local://harmj0y-schema> · <local://ldp-schema> · <local://ms-schema-searchflags> · <local://powerview-schema>

## Known gaps

Not yet satisfied: `fp_rules`, `chain`, `skill`
